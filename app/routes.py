from flask import Blueprint, request, jsonify
from .models import Member
from . import db

# Créer un Blueprint pour regrouper nos routes d'API
api_bp = Blueprint('api_bp', __name__, url_prefix='/api')

@api_bp.route('/members', methods=['GET'])
def get_members():
    members = Member.query.all()
    return jsonify([member.to_dict() for member in members])

@api_bp.route('/members', methods=['POST'])
def create_member():
    data = request.get_json()
    if not data or not 'nom' in data or not 'code' in data:
        return jsonify({'error': 'Données manquantes'}), 400

    new_member = Member(
        nom=data['nom'],
        code=data['code'],
        ip_simulee=data.get('ip_simulee')
    )
    db.session.add(new_member)
    db.session.commit()
    return jsonify(new_member.to_dict()), 201

@api_bp.route('/members/<int:member_id>', methods=['GET'])
def get_member(member_id):
    member = db.get_or_404(Member, member_id)
    return jsonify(member.to_dict())

@api_bp.route('/members/<int:member_id>', methods=['PUT'])
def update_member(member_id):
    member = db.get_or_404(Member, member_id)
    data = request.get_json()
    member.nom = data.get('nom', member.nom)
    member.code = data.get('code', member.code)
    member.ip_simulee = data.get('ip_simulee', member.ip_simulee)
    db.session.commit()
    return jsonify(member.to_dict())

@api_bp.route('/members/<int:member_id>', methods=['DELETE'])
def delete_member(member_id):
    member = db.get_or_404(Member, member_id)
    db.session.delete(member)
    db.session.commit()
    return jsonify({'success': 'Membre supprimé'})