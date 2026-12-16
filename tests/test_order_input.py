# Участник M1

import json
import os
import socket
import sqlite3
import threading
import time
import unittest
from contextlib import closing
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
        cls.token = 's06-test-client-a'
        cls.employee_token = 's07-test-employee'
        tokens = {
            'CLIENT_A_TOKEN': cls.token,
            'CLIENT_B_TOKEN': 's06-test-client-b',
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
