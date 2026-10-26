#делал участник M3

import os
import secrets
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer = HTTPBearer(auto_error=False)
USERS = {}
for variable, user_id, role in [('CLIENT_A_TOKEN', 'client-a', 'client'),
                               ('CLIENT_B_TOKEN', 'client-b', 'client'),
                               ('EMPLOYEE_TOKEN', 'employee', 'employee')]:
    token = os.getenv(variable)
    if not token or token in USERS:
        raise RuntimeError('Set three distinct nonempty tokens in environment')
    USERS[token] = {'id': user_id, 'role': role}


def current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if credentials:
        for token, user in USERS.items():
            if secrets.compare_digest(token.encode(), credentials.credentials.encode()):
                return user
    raise HTTPException(401, 'Authentication required')


def check_access(order, user):
    if user['role'] == 'client' and order['owner'] != user['id']:
        raise HTTPException(404, 'Order not found')
