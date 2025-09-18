from flask import Blueprint, request, jsonify
from .models import User, Role, TokenBlocklist
from . import db
from flask_jwt_extended import (
    create_access_token, jwt_required, get_jwt_identity, get_jwt
)
from .decorators import role_required
from .utils import log_security_event, log_audit
import pyotp
from datetime import datetime

auth_bp = Blueprint('auth_bp', __name__, url_prefix='/auth')

@auth_bp.route('/register', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau')
def register():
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
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({'error': 'Nom d\'utilisateur et mot de passe requis'}), 401

    user = User.query.filter_by(username=username).first()

    if user is None or not user.check_password(password):
        log_security_event('LOGIN_FAILED', f'Tentative échouée pour "{username}"')
        return jsonify({'error': 'Identifiants invalides'}), 401

    if user.two_factor_enabled:
        return jsonify({'message': '2FA requise', 'user_id': user.id}), 206
    else:
        additional_claims = {"role": user.role.name if user.role else None}
        access_token = create_access_token(identity=str(user.id), additional_claims=additional_claims)
        
        log_audit(action='LOGIN_SUCCESS', details=f'Connexion réussie pour "{user.username}"', user=user)
        return jsonify(access_token=access_token)


@auth_bp.route('/login/2fa', methods=['POST'])
def login_2fa_verify():
    data = request.get_json()
    user_id = data.get('user_id')
    code = data.get('code')

    if not user_id or not code:
        return jsonify({'error': 'user_id et code 2FA requis'}), 400

    user = User.query.get(user_id)
    if not user or not user.two_factor_enabled or not user.two_factor_secret:
        return jsonify({'error': 'Utilisateur invalide ou 2FA non configuré'}), 401

    totp = pyotp.TOTP(user.two_factor_secret)
    if not totp.verify(code):
        log_security_event('2FA_FAILED', f'Code 2FA invalide pour "{user.username}"')
        return jsonify({'error': 'Code 2FA invalide'}), 401

    additional_claims = {"role": user.role.name if user.role else None}
    access_token = create_access_token(identity=str(user.id), additional_claims=additional_claims)
    
    log_audit(action='LOGIN_SUCCESS_2FA', details=f'Connexion 2FA réussie pour "{user.username}"', user=user)
    return jsonify(access_token=access_token)


@auth_bp.route('/password/change', methods=['PUT'])
@jwt_required()
def change_password():
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)

    data = request.get_json()
    current_password = data.get('currentPassword')
    new_password = data.get('newPassword')

    if not current_password or not new_password:
        return jsonify({'error': 'Tous les champs sont requis'}), 400

    if not user.check_password(current_password):
        log_security_event('PASSWORD_CHANGE_FAILED',
                           f'Tentative échouée pour "{user.username}" (mdp actuel incorrect)')
        return jsonify({'error': 'Le mot de passe actuel est incorrect'}), 401

    user.set_password(new_password)
    db.session.commit()

    log_audit('PASSWORD_CHANGE_SUCCESS', f'Mot de passe changé avec succès pour "{user.username}".', user=user)
    return jsonify({'message': 'Mot de passe mis à jour avec succès'}), 200


@auth_bp.route('/2fa/generate', methods=['POST'])
@jwt_required()
def generate_2fa_secret():
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)

    user.two_factor_secret = pyotp.random_base32()
    db.session.commit()

    totp = pyotp.TOTP(user.two_factor_secret)
    provisioning_uri = totp.provisioning_uri(name=user.email or user.username,
                                             issuer_name='VPNsOrchestrator')

    return jsonify({'uri': provisioning_uri})


@auth_bp.route('/2fa/enable', methods=['POST'])
@jwt_required()
def enable_2fa():
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    code = request.json.get('code')

    if not user.two_factor_secret:
        return jsonify({'error': 'Générez d\'abord un secret 2FA'}), 400

    totp = pyotp.TOTP(user.two_factor_secret)
    if totp.verify(code):
        user.two_factor_enabled = True
        db.session.commit()
        log_audit('2FA_ENABLED', f'2FA activée pour "{user.username}".', user=user)
        return jsonify({'message': '2FA activée avec succès'}), 200
    else:
        log_security_event('2FA_ENABLE_FAILED',
                           f'Code d\'activation 2FA invalide pour "{user.username}"')
        return jsonify({'error': 'Code de vérification invalide'}), 400


@auth_bp.route('/2fa/disable', methods=['POST'])
@jwt_required()
def disable_2fa():
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    user.two_factor_enabled = False
    db.session.commit()
    log_audit('2FA_DISABLED', f'2FA désactivée pour "{user.username}".', user=user)
    return jsonify({'message': '2FA désactivée avec succès'}), 200


@auth_bp.route('/logout', methods=['POST'])
@jwt_required()
def logout():
    jti = get_jwt()['jti']
    now = datetime.utcnow()
    db.session.add(TokenBlocklist(jti=jti, created_at=now))
    db.session.commit()
    log_audit('LOGOUT', 'Déconnexion réussie.')
    return jsonify(message="Déconnexion réussie"), 200