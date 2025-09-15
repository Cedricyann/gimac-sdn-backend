# Dans app/auth_routes.py

from flask import Blueprint, request, jsonify
from .models import User, Role
from . import db
from flask_jwt_extended import create_access_token, jwt_required
from .decorators import role_required
from .utils import log_security_event
auth_bp = Blueprint('auth_bp', __name__, url_prefix='/auth')

@auth_bp.route('/register', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau')
def register():
    """Endpoint pour qu'un admin enregistre un nouvel utilisateur avec un rôle."""
    data = request.get_json()
    if not data or not all(k in data for k in ['username', 'password', 'role_name']):
        return jsonify({'error': 'Les champs username, password et role_name sont requis'}), 400

    if User.query.filter_by(username=data['username']).first():
        return jsonify({'error': 'Ce nom d\'utilisateur existe déjà'}), 400

    role = Role.query.filter_by(name=data['role_name']).first()
    if not role:
        return jsonify({'error': f"Le rôle '{data['role_name']}' n'existe pas."}), 400

    new_user = User(username=data['username'], role=role)
    new_user.set_password(data['password'])
    db.session.add(new_user)
    db.session.commit()

    return jsonify(new_user.to_dict()), 201

@auth_bp.route('/login', methods=['POST'])
def login():
    """Endpoint pour connecter un utilisateur et retourner un jeton JWT avec son rôle."""
    data = request.get_json()
    if not data or not 'username' in data or not 'password' in data:
        return jsonify({'error': 'Nom d\'utilisateur et mot de passe requis'}), 401
    
    # On récupère le nom d'utilisateur pour pouvoir le logger
    username_attempt = data.get('username')
    
    user = User.query.filter_by(username=username_attempt).first()
    
    if user is None or not user.check_password(data['password']):
        # --- JOURNALISATION D'UN ÉCHEC ---
        # On ne peut pas utiliser log_audit car l'utilisateur n'est pas authentifié.
        # On va donc créer une entrée de log manuelle sans user_id.
        try:
            log_entry = AuditLog(action='LOGIN_FAILED', details=f'Tentative de connexion échouée pour l\'utilisateur "{username_attempt}"')
            db.session.add(log_entry)
            db.session.commit()
        except Exception as e:
            print(f"Erreur lors de la journalisation de l'échec de connexion: {e}")
        
        return jsonify({'error': 'Identifiants invalides'}), 401
        
    # Si on arrive ici, le login a réussi.
    
    additional_claims = {"role": user.role.name if user.role else None}
    access_token = create_access_token(identity=str(user.id), additional_claims=additional_claims)
    
    # --- JOURNALISATION D'UN SUCCÈS ---
    # Ici, on peut utiliser notre fonction d'aide car on va avoir un jeton valide.
    # Pour cela, on doit créer une entrée de log manuelle car log_audit dépend du jeton.
    try:
        log_entry = AuditLog(user_id=user.id, action='LOGIN_SUCCESS', details=f'Connexion réussie pour l\'utilisateur "{user.username}"')
        db.session.add(log_entry)
        db.session.commit()
    except Exception as e:
        print(f"Erreur lors de la journalisation du succès de connexion: {e}")
        
    return jsonify(access_token=access_token)