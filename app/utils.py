# Dans app/utils.py
import logging
from datetime import datetime
from flask import request, has_request_context
from flask_jwt_extended import get_jwt_identity, jwt_required
from .models import AuditLog, User
from . import db

# Configuration du logger pour l'audit
audit_logger = logging.getLogger('audit')

def log_audit(action, details="", resource_type=None, resource_id=None, ip_address=None):
    """
    Enregistre une action dans le journal d'audit avec informations détaillées.
    
    Args:
        action (str): Action effectuée (ex: 'CREATE_TUNNEL', 'DELETE_MEMBER')
        details (str): Description détaillée de l'action
        resource_type (str, optional): Type de ressource affectée (ex: 'TUNNEL', 'MEMBER')
        resource_id (int, optional): ID de la ressource affectée
        ip_address (str, optional): Adresse IP du client (auto-détectée si non fournie)
    
    Returns:
        bool: True si le log a été créé avec succès, False sinon
    """
    try:
        # Récupérer l'ID de l'utilisateur depuis le jeton JWT
        user_id = None
        try:
            if has_request_context():
                user_id = get_jwt_identity()
        except Exception:
            # Pas de contexte JWT valide, on continue sans user_id
            pass
        
        # Auto-détection de l'adresse IP si pas fournie
        if not ip_address and has_request_context():
            try:
                # Gérer les cas avec proxy (Nginx, Apache, etc.)
                ip_address = request.environ.get('HTTP_X_FORWARDED_FOR') or \
                           request.environ.get('HTTP_X_REAL_IP') or \
                           request.environ.get('REMOTE_ADDR', 'Unknown')
                
                # Prendre la première IP si plusieurs (cas des proxies)
                if ',' in ip_address:
                    ip_address = ip_address.split(',')[0].strip()
            except Exception:
                ip_address = 'Unknown'
        
        # Validation de l'utilisateur si fourni
        if user_id:
            try:
                user_id = int(user_id)
                # Vérifier que l'utilisateur existe
                user = User.query.get(user_id)
                if not user:
                    audit_logger.warning(f"Tentative de log d'audit avec user_id inexistant: {user_id}")
                    user_id = None
            except (ValueError, TypeError):
                audit_logger.warning(f"user_id invalide pour l'audit: {user_id}")
                user_id = None
        
        # Créer l'entrée de log avec toutes les informations disponibles
        log_data = {
            'user_id': user_id,
            'action': action[:100],  # Limiter la taille pour éviter les erreurs DB
            'details': details[:500] if details else "",  # Limiter la taille
            'ip_address': ip_address[:45] if ip_address else None,  # IPv6 max = 45 chars
            'timestamp': datetime.utcnow()
        }
        
        # Ajouter les informations de ressource si disponibles
        if resource_type:
            log_data['resource_type'] = resource_type[:50]
        if resource_id:
            log_data['resource_id'] = resource_id
            
        new_log_entry = AuditLog(**log_data)
        db.session.add(new_log_entry)
        db.session.commit()
        
        # Log de confirmation pour debugging
        audit_logger.info(f"Audit log créé: {action} par user {user_id or 'Anonymous'}")
        return True
        
    except Exception as e:
        # Rollback en cas d'erreur
        try:
            db.session.rollback()
        except Exception:
            pass
            
        # Log l'erreur sans faire planter l'application
        error_msg = f"Erreur lors de la journalisation d'audit: {str(e)}"
        audit_logger.error(error_msg)
        print(error_msg)  # Fallback si le logger n'est pas configuré
        return False

def log_security_event(event_type, details, severity="INFO", user_id=None):
    """
    Log spécialisé pour les événements de sécurité critiques.
    
    Args:
        event_type (str): Type d'événement (ex: 'LOGIN_FAILED', 'UNAUTHORIZED_ACCESS')
        details (str): Détails de l'événement
        severity (str): Niveau de gravité ('INFO', 'WARNING', 'CRITICAL')
        user_id (int, optional): ID utilisateur si différent du contexte JWT
    """
    action = f"SECURITY_{event_type}"
    enhanced_details = f"[{severity}] {details}"
    
    # Utiliser l'user_id fourni ou celui du contexte JWT
    original_user_id = None
    if user_id:
        try:
            # Temporairement override le user_id pour ce log
            original_user_id = get_jwt_identity() if has_request_context() else None
        except:
            pass
    
    success = log_audit(
        action=action, 
        details=enhanced_details,
        resource_type="SECURITY",
        ip_address=None  # Auto-détecté par log_audit
    )
    
    # Log additionnel pour les événements critiques
    if severity == "CRITICAL":
        audit_logger.critical(f"ÉVÉNEMENT SÉCURITÉ CRITIQUE: {event_type} - {details}")
    
    return success

def log_system_event(event_type, details):
    """
    Log pour les événements système (démarrage, arrêt, erreurs critiques, etc.).
    
    Args:
        event_type (str): Type d'événement système
        details (str): Détails de l'événement
    """
    return log_audit(
        action=f"SYSTEM_{event_type}",
        details=details,
        resource_type="SYSTEM"
    )

# Décorateur pour automatiser l'audit sur certaines fonctions
def audit_action(action_name, details_template=None):
    """
    Décorateur pour automatiquement logger les actions.
    
    Usage:
        @audit_action("DELETE_TUNNEL", "Tunnel {tunnel_id} supprimé")
        def delete_tunnel(tunnel_id):
            # ... logique de suppression
            pass
    """
    def decorator(func):
        def wrapper(*args, **kwargs):
            try:
                result = func(*args, **kwargs)
                
                # Construire les détails à partir du template si fourni
                details = ""
                if details_template:
                    try:
                        # Essayer de formater avec les arguments de la fonction
                        details = details_template.format(*args, **kwargs)
                    except:
                        details = details_template
                
                log_audit(action_name, details)
                return result
            except Exception as e:
                # Logger l'échec de l'action
                log_audit(f"{action_name}_FAILED", f"Erreur: {str(e)}")
                raise  # Re-lever l'exception
        return wrapper
    return decorator