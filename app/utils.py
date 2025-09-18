import logging
from datetime import datetime
from flask import request, has_request_context
from flask_jwt_extended import get_jwt_identity
from .models import AuditLog, User
from . import db

audit_logger = logging.getLogger('audit')

def log_audit(action, details="", resource_type=None, resource_id=None, ip_address=None, user=None):
    try:
        user_id = None

        if user:
            if isinstance(user, User):
                user_id = user.id
            else:
                audit_logger.warning(f"Objet user invalide passé à log_audit: {user}")
        
        if not user_id and has_request_context():
            try:
                # get_jwt_identity() returns a string, it must be handled
                jwt_identity = get_jwt_identity()
                if jwt_identity:
                    user_id = int(jwt_identity)
            except Exception:
                user_id = None

        if user_id:
            try:
                u = User.query.get(user_id)
                if not u:
                    audit_logger.warning(f"Tentative de log avec user_id inexistant: {user_id}")
                    user_id = None
            except (ValueError, TypeError):
                audit_logger.warning(f"user_id invalide pour l'audit: {user_id}")
                user_id = None

        if not ip_address and has_request_context():
            try:
                ip_address = (
                    request.environ.get('HTTP_X_FORWARDED_FOR')
                    or request.environ.get('HTTP_X_REAL_IP')
                    or request.environ.get('REMOTE_ADDR')
                    or 'Unknown'
                )
                if ',' in ip_address:
                    ip_address = ip_address.split(',')[0].strip()
            except Exception:
                ip_address = 'Unknown'
        
        log_data = {
            'user_id': user_id,
            'action': action[:100],
            'details': details[:500] if details else "",
            'ip_address': ip_address[:45] if ip_address else None,
            'timestamp': datetime.utcnow()
        }

        if resource_type:
            log_data['resource_type'] = resource_type[:50]
        if resource_id:
            log_data['resource_id'] = resource_id

        new_log_entry = AuditLog(**log_data)
        db.session.add(new_log_entry)
        db.session.commit()

        audit_logger.info(f"Audit log créé: {action} par user {user_id or 'Anonymous'}")
        return True

    except Exception as e:
        try:
            db.session.rollback()
        except Exception:
            pass
        error_msg = f"Erreur lors de la journalisation d'audit: {str(e)}"
        audit_logger.error(error_msg)
        print(error_msg)
        return False


def log_security_event(event_type, details, severity="INFO", user=None):
    action = f"SECURITY_{event_type}"
    enhanced_details = f"[{severity}] {details}"

    success = log_audit(
        action=action,
        details=enhanced_details,
        resource_type="SECURITY",
        ip_address=None,
        user=user
    )

    if severity == "CRITICAL":
        audit_logger.critical(f"ÉVÉNEMENT SÉCURITÉ CRITIQUE: {event_type} - {details}")

    return success


def log_system_event(event_type, details):
    return log_audit(
        action=f"SYSTEM_{event_type}",
        details=details,
        resource_type="SYSTEM"
    )


def audit_action(action_name, details_template=None):
    def decorator(func):
        def wrapper(*args, **kwargs):
            try:
                result = func(*args, **kwargs)
                details = ""
                if details_template:
                    try:
                        details = details_template.format(*args, **kwargs)
                    except Exception:
                        details = details_template
                log_audit(action_name, details)
                return result
            except Exception as e:
                log_audit(f"{action_name}_FAILED", f"Erreur: {str(e)}")
                raise
        return wrapper
    return decorator