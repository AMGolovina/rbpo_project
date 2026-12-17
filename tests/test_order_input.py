# Участник M1

import json
import os
import secrets
import subprocess
import sys
import socket
import sqlite3
import threading
import time
import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import uvicorn


class OrderInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.database = Path(temp.name) / 'orders.sqlite3'
        cls.token = secrets.token_urlsafe(32)
        cls.other_token = secrets.token_urlsafe(32)
        cls.employee_token = secrets.token_urlsafe(32)
        tokens = {
            'CLIENT_A_TOKEN': cls.token,
            'CLIENT_B_TOKEN': cls.other_token,
            'EMPLOYEE_TOKEN': cls.employee_token,
            'DATABASE': str(cls.database),
        }
        environment = patch.dict(os.environ, tokens)
        environment.start()
        cls.addClassCleanup(environment.stop)

        listener = socket.socket()
        cls.addClassCleanup(listener.close)
        listener.bind(('127.0.0.1', 0))
        cls.url = f'http://127.0.0.1:{listener.getsockname()[1]}'
        server = uvicorn.Server(uvicorn.Config('server:app', log_level='warning'))
        thread = threading.Thread(target=server.run, kwargs={'sockets': [listener]}, daemon=True)
        thread.start()

        def stop_server():
            server.should_exit = True
            thread.join(timeout=5)

        cls.addClassCleanup(stop_server)
        deadline = time.monotonic() + 5
        while thread.is_alive() and time.monotonic() < deadline:
            try:
                if cls.request('/health') == (200, {'status': 'ok'}):
                    return
            except URLError:
                time.sleep(0.05)
        raise RuntimeError('Order API did not become ready')

    @classmethod
    def request(cls, path, body=None, *, method=None, token=None):
        headers = {'Authorization': f'Bearer {cls.token if token is None else token}'}
        data = None
        if body is not None:
            headers['Content-Type'] = 'application/json'
            data = json.dumps(body).encode()
        request = Request(cls.url + path, data=data, headers=headers, method=method)
        try:
            response = urlopen(request, timeout=2)
        except HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response)

    def test_nosniff_header_on_success_and_error_responses(self):
        cases = [
            ('/health', None, None, 200),
            ('/catalog', None, None, 200),
            ('/orders', None, None, 401),
            ('/missing-route', None, None, 404),
            ('/orders', self.employee_token, {'items': [{'product_id': 1, 'quantity': 1}]}, 403),
            ('/orders', self.token, {'items': []}, 422),
        ]
        for path, token, body, expected in cases:
            with self.subTest(path=path, status=expected):
                headers = {} if token is None else {'Authorization': 'Bearer ' + token}
                data = None
                if body is not None:
                    headers['Content-Type'] = 'application/json'
                    data = json.dumps(body).encode()
                request = Request(self.url + path, data=data, headers=headers)
                try:
                    response = urlopen(request, timeout=2)
                except HTTPError as error:
                    response = error
                with response:
                    self.assertEqual(response.status, expected)
                    self.assertEqual(response.headers.get('X-Content-Type-Options'), 'nosniff')
                    self.assertIn('application/json', response.headers.get('Content-Type', ''))

    def create_valid_order(self):
        status, order = self.request('/orders', {'items': [{'product_id': 1, 'quantity': 2}]})
        self.assertEqual(status, 201)
        return order

    def snapshot(self):
        with closing(sqlite3.connect(self.database)) as db:
            return (
                db.execute('SELECT * FROM orders ORDER BY id').fetchall(),
                db.execute('SELECT * FROM items ORDER BY rowid').fetchall(),
            )

    def test_invalid_positions_leave_orders_and_items_unchanged(self):
        self.create_valid_order()
        before = self.snapshot()
        valid_item = {'product_id': 1, 'quantity': 2}
        cases = [
            (repr(quantity), [valid_item, {'product_id': 1, 'quantity': quantity}], 422)
            for quantity in (0, -1, 1001, 1.5, '2', True)
        ]
        cases.extend([
            ('empty list', [], 422),
            ('101 items', [valid_item] * 101, 422),
            ('unknown product', [valid_item, {'product_id': 999, 'quantity': 1}], 400),
        ])
        for label, items, expected_status in cases:
            with self.subTest(case=label):
                status, _ = self.request('/orders', {'items': items})
                self.assertEqual(status, expected_status)
                self.assertEqual(self.snapshot(), before)

    def test_valid_order_is_saved_and_can_be_read(self):
        before_orders, before_items = self.snapshot()
        order = self.create_valid_order()
        self.assertEqual(order['owner'], 'client-a')
        self.assertEqual(order['status'], 'created')
        self.assertEqual(order['total'], 20000)
        self.assertEqual(order['items'], [{'product_id': 1, 'quantity': 2, 'price': 10000}])
        self.assertEqual(self.request(f"/orders/{order['id']}"), (200, order))
        orders, items = self.snapshot()
        self.assertEqual(orders, before_orders + [(order['id'], 'client-a', 'created', 20000)])
        self.assertEqual(items, before_items + [(order['id'], 1, 2, 10000)])

    def test_only_employee_can_accept_and_complete_order(self):
        order = self.create_valid_order()
        order_path = f"/orders/{order['id']}"
        self.assertEqual(order['status'], 'created')

        for action, next_status in [('accept', 'accepted'), ('complete', 'completed')]:
            with self.subTest(action=action):
                path = f'{order_path}/{action}'
                before = self.snapshot()

                status, _ = self.request(path, method='POST')
                self.assertEqual(status, 403)
                self.assertEqual(self.snapshot(), before)

                expected_order = {**order, 'status': next_status}
                self.assertEqual(
                    self.request(path, method='POST', token=self.employee_token),
                    (200, expected_order),
                )
                self.assertEqual(self.request(order_path), (200, expected_order))
                order = expected_order

    def test_guest_and_unknown_token_cannot_access_orders(self):
        order = self.create_valid_order()
        before = self.snapshot()
        for token in ('', secrets.token_urlsafe(32)):
            for path, body, method in [
                ('/orders', None, 'GET'),
                (f"/orders/{order['id']}", None, 'GET'),
                ('/orders', {'items': [{'product_id': 1, 'quantity': 1}]}, 'POST'),
                *[(f"/orders/{order['id']}/{action}", None, 'POST')
                  for action in ('accept', 'complete', 'cancel')],
            ]:
                with self.subTest(path=path, authenticated=bool(token)):
                    self.assertEqual(self.request(path, body, method=method, token=token)[0], 401)
                    self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.request('/catalog', token='')[0], 200)

    def test_foreign_order_cannot_be_read_listed_or_cancelled(self):
        order = self.create_valid_order()
        before = self.snapshot()
        path = f"/orders/{order['id']}"
        self.assertEqual(self.request(path, token=self.other_token)[0], 404)
        status, listed = self.request('/orders', token=self.other_token)
        self.assertEqual(status, 200)
        self.assertNotIn(order['id'], [value['id'] for value in listed])
        self.assertEqual(self.request(path + '/cancel', method='POST', token=self.other_token)[0], 404)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.request(path), (200, order))

    def test_owner_price_and_sql_payload_are_rejected(self):
        before = self.snapshot()
        valid = {'items': [{'product_id': 1, 'quantity': 1}]}
        for body in (valid | {'owner': 'client-b'}, valid | {'total': 1},
                     {'items': [{'product_id': 1, 'quantity': 1, 'price': 1}]},
                     {'items': [{'product_id': '1 OR 1=1', 'quantity': 1}]}):
            with self.subTest(body=body):
                self.assertEqual(self.request('/orders', body)[0], 422)
                self.assertEqual(self.snapshot(), before)

    def test_client_cancellation_depends_on_owner_and_state(self):
        created = self.create_valid_order()
        path = f"/orders/{created['id']}"
        self.assertEqual(self.request(path + '/cancel', method='POST')[1]['status'], 'cancelled')
        before = self.snapshot()
        self.assertEqual(self.request(path + '/cancel', method='POST')[0], 409)
        self.assertEqual(self.snapshot(), before)
        accepted = self.create_valid_order()
        path = f"/orders/{accepted['id']}"
        self.assertEqual(self.request(path + '/accept', method='POST', token=self.employee_token)[0], 200)
        before = self.snapshot()
        self.assertEqual(self.request(path + '/cancel', method='POST')[0], 409)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.request(path + '/cancel', method='POST', token=self.employee_token)[1]['status'], 'cancelled')

    def test_parallel_accept_and_terminal_state_are_guarded(self):
        order = self.create_valid_order()
        path = f"/orders/{order['id']}"
        before = self.snapshot()
        self.assertEqual(self.request(path + '/complete', method='POST', token=self.employee_token)[0], 409)
        self.assertEqual(self.snapshot(), before)
        barrier = threading.Barrier(2)

        def accept():
            barrier.wait(timeout=2)
            return self.request(path + '/accept', method='POST', token=self.employee_token)[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _: accept(), range(2))), [200, 409])
        self.assertEqual(self.request(path + '/complete', method='POST', token=self.employee_token)[0], 200)
        before = self.snapshot()
        for action in ('accept', 'complete', 'cancel'):
            self.assertEqual(self.request(path + '/' + action, method='POST', token=self.employee_token)[0], 409)
            self.assertEqual(self.snapshot(), before)

    def test_employee_cannot_create_order(self):
        before = self.snapshot()
        self.assertEqual(self.request('/orders', {'items': [{'product_id': 1, 'quantity': 1}]},
                                      token=self.employee_token)[0], 403)
        self.assertEqual(self.snapshot(), before)


class SecurityConfigurationTests(unittest.TestCase):
    """M3: import authentication in a fresh process for every configuration."""

    def load_security(self, tokens):
        env = os.environ.copy()
        for name in ('CLIENT_A_TOKEN', 'CLIENT_B_TOKEN', 'EMPLOYEE_TOKEN'):
            env.pop(name, None)
        env.update(tokens)
        return subprocess.run([sys.executable, '-B', '-c', 'import security'],
                              env=env, capture_output=True)

    def tokens(self):
        return {name: secrets.token_urlsafe(32) for name in
                ('CLIENT_A_TOKEN', 'CLIENT_B_TOKEN', 'EMPLOYEE_TOKEN')}

    def test_missing_and_duplicate_tokens_fail_closed(self):
        self.assertNotEqual(self.load_security({}).returncode, 0)
        tokens = self.tokens()
        tokens['EMPLOYEE_TOKEN'] = tokens['CLIENT_A_TOKEN']
        self.assertNotEqual(self.load_security(tokens).returncode, 0)

    def test_short_tokens_fail_closed(self):
        tokens = self.tokens()
        for invalid in ('demo-employee', 'a' * 31, 'a' * 31 + ' ', '\u044f' * 32):
            with self.subTest(case=repr(invalid)):
                tokens['EMPLOYEE_TOKEN'] = invalid
                self.assertNotEqual(self.load_security(tokens).returncode, 0)

    def test_distinct_random_tokens_allow_startup(self):
        result = self.load_security(self.tokens())
        self.assertEqual(result.returncode, 0, result.stderr.decode())
