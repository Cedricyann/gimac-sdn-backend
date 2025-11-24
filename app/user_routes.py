from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from .models import User
from . import db
from .utils import log_audit

user_bp = Blueprint('user_bp', __name__, url_prefix='/api/profile')

@user_bp.route('/', methods=['GET'])
@jwt_required()
def get_profile():
    # CORRECTIF : Convertir l'identité (string) en entier
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "Utilisateur non trouvé"}), 404
    return jsonify(user.to_dict()), 200

@user_bp.route('/', methods=['PUT'])
@jwt_required()
def update_profile():
    # CORRECTIF : Convertir l'identité (string) en entier
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "Utilisateur non trouvé"}), 404

    data = request.get_json()
    if not data:
        return jsonify({"error": "Données manquantes"}), 400

    user.first_name = data.get('firstName', user.first_name)
    user.last_name = data.get('lastName', user.last_name)
    user.email = data.get('email', user.email)
    user.phone_number = data.get('phone', user.phone_number)
    
    db.session.commit()
    
    log_audit('UPDATE_PROFILE', f'Le profil de l\'utilisateur "{user.username}" a été mis à jour.')
    
    return jsonify(user.to_dict()), 200

@user_bp.route('/preferences', methods=['PUT'])
@jwt_required()
def update_preferences():
    # CORRECTIF : Convertir l'identité (string) en entier
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "Utilisateur non trouvé"}), 404
    
    data = request.get_json()
    if not data:
        return jsonify({"error": "Données manquantes"}), 400
    
    current_prefs = user.preferences or {}
    current_prefs.update(data)
    user.preferences = current_prefs
    
    db.session.commit()
    
    log_audit('UPDATE_PREFERENCES', f'Les préférences de l\'utilisateur "{user.username}" ont été mises à jour.')

    return jsonify(user.to_dict()), 200

@user_bp.route('/password', methods=['PUT'])
@jwt_required()
def update_password():
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "Utilisateur non trouvé"}), 404

    data = request.get_json()
    current_password = data.get('currentPassword')
    new_password = data.get('newPassword')

    if not current_password or not new_password:
        return jsonify({"error": "Mot de passe actuel et nouveau mot de passe requis"}), 400

    # Vérifier le mot de passe actuel
    # (Note: Assurez-vous que votre modèle User a une méthode 'check_password')
    if not user.check_password(current_password):
        return jsonify({"error": "Le mot de passe actuel est incorrect"}), 403

    # Définir le nouveau mot de passe
    user.set_password(new_password)
    db.session.commit()
    
    log_audit('PASSWORD_UPDATED', f'Le mot de passe de l\'utilisateur "{user.username}" a été mis à jour.')
    
    return jsonify({'message': 'Mot de passe mis à jour avec succès'}), 200

@user_bp.route('/avatar', methods=['POST'])
@jwt_required()
def upload_avatar():
    return jsonify({'message': 'Fonctionnalité d\'upload d\'avatar non implémentée'}), 501

@user_bp.route('/avatar', methods=['DELETE'])
@jwt_required()
def remove_avatar():
    # CORRECTIF : Convertir l'identité (string) en entier
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "Utilisateur non trouvé"}), 404
        
    user.avatar_url = None
    db.session.commit()
    log_audit('AVATAR_REMOVED', f'L\'avatar de l\'utilisateur "{user.username}" a été supprimé.')
    return jsonify({'message': 'Avatar supprimé avec succès'}), 200