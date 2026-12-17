#делал участник M1

from contextlib import asynccontextmanager
from typing import Literal
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field
import database
from security import current_user, check_access


class Item(BaseModel):
    model_config = ConfigDict(extra='forbid')
    product_id: int = Field(strict=True, ge=1, le=2147483647)
    quantity: int = Field(strict=True, ge=1, le=1000)


class NewOrder(BaseModel):
    model_config = ConfigDict(extra='forbid')
    items: list[Item] = Field(min_length=1, max_length=100)


@asynccontextmanager
async def lifespan(app):
    database.initialize()
    yield


app = FastAPI(title='Order API', lifespan=lifespan)


@app.middleware('http')
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


@app.get('/health')
def health():
    return {'status': 'ok'}


@app.get('/catalog')
def catalog():
    return database.catalog()


@app.get('/orders')
def orders(user=Depends(current_user)):
    return database.list_orders(user['id'] if user['role'] == 'client' else None)


@app.get('/orders/{order_id}')
def order(order_id: int, user=Depends(current_user)):
    result = database.get_order(order_id)
    check_access(result, user)
    return result


@app.post('/orders', status_code=201)
def create_order(body: NewOrder, user=Depends(current_user)):
    if user['role'] != 'client':
        raise HTTPException(403, 'Client role required')
    return database.create_order(user['id'], body.items)


@app.post('/orders/{order_id}/{action}')
def change_order(order_id: int, action: Literal['accept', 'complete', 'cancel'],
                 user=Depends(current_user)):
    if action != 'cancel' and user['role'] != 'employee':
        raise HTTPException(403, 'Employee role required')
    check_access(database.get_order(order_id), user)
    return database.change_order(order_id, action, user['role'])
