from functools import wraps
from flask import jsonify
from flask_jwt_extended import get_jwt

def role_required(*roles):
    def wrapper(fn):
        @wraps(fn)
        def decorator(*args, **kwargs):
            claims = get_jwt()
            user_role = claims.get("role", "guest")

            if user_role not in roles:
                return jsonify(msg=f"Accès refusé: Rôle '{', '.join(roles)}' requis."), 403

            return fn(*args, **kwargs)
        return decorator
    return wrapper