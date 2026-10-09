#делал участник M2

import os
import sqlite3
from contextlib import contextmanager
from fastapi import HTTPException

DATABASE = os.getenv('DATABASE', 'orders.sqlite3')


@contextmanager
def connect():
    db = sqlite3.connect(DATABASE, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys = ON')
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize():
    with connect() as db:
        db.executescript('''
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                price INTEGER NOT NULL CHECK(price > 0));
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY, owner TEXT NOT NULL,
                status TEXT NOT NULL, total INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS items (
                order_id INTEGER REFERENCES orders(id),
                product_id INTEGER REFERENCES products(id),
                quantity INTEGER NOT NULL, price INTEGER NOT NULL);
            INSERT OR IGNORE INTO products VALUES (1, 'Notebook', 10000);
            INSERT OR IGNORE INTO products VALUES (2, 'Pen', 2500);
        ''')


def catalog():
    with connect() as db:
        return [dict(row) for row in db.execute('SELECT * FROM products ORDER BY id')]


def read_order(db, order_id):
    if not 1 <= order_id <= 9223372036854775807:
        raise HTTPException(404, 'Order not found')
    row = db.execute('SELECT * FROM orders WHERE id = ?', (order_id,)).fetchone()
    if row is None:
        raise HTTPException(404, 'Order not found')
    return dict(row) | {'items': [dict(item) for item in db.execute(
        'SELECT product_id, quantity, price FROM items WHERE order_id = ?', (order_id,))]}


def get_order(order_id):
    with connect() as db:
        return read_order(db, order_id)


def list_orders(owner):
    with connect() as db:
        rows = db.execute('SELECT id FROM orders ORDER BY id') if owner is None else db.execute(
            'SELECT id FROM orders WHERE owner = ? ORDER BY id', (owner,))
        return [read_order(db, row['id']) for row in rows.fetchall()]


def create_order(owner, items):
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        positions = []
        for item in items:
            product = db.execute('SELECT price FROM products WHERE id = ?', (item.product_id,)).fetchone()
            if product is None:
                raise HTTPException(400, 'Unknown product')
            positions.append((item.product_id, item.quantity, product['price']))
        total = sum(quantity * price for _, quantity, price in positions)
        order_id = db.execute('INSERT INTO orders(owner, status, total) VALUES (?, ?, ?)',
                              (owner, 'created', total)).lastrowid
        db.executemany('INSERT INTO items VALUES (?, ?, ?, ?)',
                       [(order_id, *position) for position in positions])
        return read_order(db, order_id)


def change_order(order_id, action, role):
    before, after = {'accept': ('created', 'accepted'),
                     'complete': ('accepted', 'completed'),
                     'cancel': ('created', 'cancelled')}[action]
    allowed = (before, 'accepted') if action == 'cancel' and role == 'employee' else (before, before)
    with connect() as db:
        changed = db.execute('UPDATE orders SET status = ? WHERE id = ? AND status IN (?, ?)',
                             (after, order_id, *allowed)).rowcount
        if changed != 1:
            raise HTTPException(409, 'Invalid or repeated transition')
        return read_order(db, order_id)
