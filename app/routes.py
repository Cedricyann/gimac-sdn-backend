from flask import Blueprint, request, jsonify
from .models import Member, SecurityPolicy, VpnTunnel
from . import db
from .sdn_controller import FloodlightController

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

@api_bp.route('/policies', methods=['POST'])
def create_policy():
    data = request.get_json()
    if not data or 'nom' not in data:
        return jsonify({'error': 'Le nom de la politique est requis'}), 400

    new_policy = SecurityPolicy(nom=data['nom'])
    db.session.add(new_policy)
    db.session.commit()
    return jsonify(new_policy.to_dict()), 201

@api_bp.route('/policies', methods=['GET'])
def get_policies():
    policies = SecurityPolicy.query.all()
    return jsonify([policy.to_dict() for policy in policies])

#@api_bp.route('/tunnels', methods=['POST'])
#def create_tunnel():
 #   data = request.get_json()
  #  if not data or 'nom' not in data or 'src_ip' not in data or 'dst_ip' not in data:
   #     return jsonify({'error': 'Les champs nom, src_ip et dst_ip sont requis'}), 400

    #new_tunnel = VpnTunnel(
     #   nom=data['nom'],
      #  src_ip=data['src_ip'],
       # dst_ip=data['dst_ip'],
        #policy_id=data.get('policy_id') # Optionnel
    #)
    #db.session.add(new_tunnel)
    #db.session.commit()
    #return jsonify(new_tunnel.to_dict()), 201

@api_bp.route('/tunnels', methods=['GET'])
def get_tunnels():
    tunnels = VpnTunnel.query.all()
    return jsonify([tunnel.to_dict() for tunnel in tunnels])

@api_bp.route('/tunnels/<int:tunnel_id>', methods=['PUT'])
def update_tunnel(tunnel_id):
    tunnel = db.get_or_404(VpnTunnel, tunnel_id)
    data = request.get_json()

    # Mettre à jour les champs si fournis dans la requête
    tunnel.nom = data.get('nom', tunnel.nom)
    tunnel.status = data.get('status', tunnel.status)
    tunnel.policy_id = data.get('policy_id', tunnel.policy_id)

    db.session.commit()
    return jsonify(tunnel.to_dict())

#@api_bp.route('/tunnels/<int:tunnel_id>', methods=['DELETE'])
#def delete_tunnel(tunnel_id):
#    tunnel = db.get_or_404(VpnTunnel, tunnel_id)
#    db.session.delete(tunnel)
#    db.session.commit()
#    return jsonify({'success': 'Tunnel supprimé'})

@api_bp.route('/tunnels', methods=['POST'])
def create_tunnel():
    data = request.get_json()
    if not data or 'nom' not in data or 'src_ip' not in data or 'dst_ip' not in data:
        return jsonify({'error': 'Les champs nom, src_ip et dst_ip sont requis'}), 400
    
    # Étape 1: Sauvegarder le tunnel en base de données avec un statut PENDING
    new_tunnel = VpnTunnel(
        nom=data['nom'],
        src_ip=data['src_ip'],
        dst_ip=data['dst_ip'],
        policy_id=data.get('policy_id'),
        status='PENDING'
    )
    db.session.add(new_tunnel)
    db.session.commit()

    # Étape 2: Pousser les règles de flux vers le contrôleur SDN
    sdn = FloodlightController()
    
    # Note: Pour une vraie implémentation, il faudrait trouver dynamiquement
    # les switchs et les ports. Pour l'instant, on les met en dur pour le test.
    flow_forward = {
        "switch":"00:00:00:00:00:00:00:01",
        "name":f"tun-{new_tunnel.id}-forward",
        "priority":"32768",
        "ipv4_src":new_tunnel.src_ip,
        "ipv4_dst":new_tunnel.dst_ip,
        "eth_type":"0x0800",
        "actions":"output=2"
    }
    
    flow_return = {
        "switch":"00:00:00:00:00:00:00:01",
        "name":f"tun-{new_tunnel.id}-return",
        "priority":"32768",
        "ipv4_src":new_tunnel.dst_ip,
        "ipv4_dst":new_tunnel.src_ip,
        "eth_type":"0x0800",
        "actions":"output=1"
    }

    success_fwd, _ = sdn.push_flow(flow_forward)
    success_ret, _ = sdn.push_flow(flow_return)

    # Étape 3: Mettre à jour le statut du tunnel en fonction du résultat
    if success_fwd and success_ret:
        new_tunnel.status = 'ACTIVE'
        db.session.commit()
        return jsonify(new_tunnel.to_dict()), 201
    else:
        # En cas d'échec, on annule (compensation) : on supprime le tunnel de la BDD
           # En cas d'échec, on annule la création (rollback)
        sdn.delete_flow(f"tun-{new_tunnel.id}-forward")
        sdn.delete_flow(f"tun-{new_tunnel.id}-return")
        db.session.delete(new_tunnel)
        db.session.commit()
        return jsonify({'error': 'Échec de la configuration du tunnel sur le réseau SDN'}), 500

@api_bp.route('/tunnels/<int:tunnel_id>', methods=['DELETE'])
# NOUVELLE VERSION (CORRIGÉE)
@api_bp.route('/tunnels/<int:tunnel_id>', methods=['GET', 'DELETE'])
def handle_single_tunnel(tunnel_id):
    tunnel = db.get_or_404(VpnTunnel, tunnel_id)
    
    if request.method == 'GET':
        return jsonify(tunnel.to_dict())
    
    if request.method == 'DELETE':
        # Étape 1: Supprimer les règles de flux du réseau
        sdn = FloodlightController()
        sdn.delete_flow(f"tun-{tunnel.id}-forward")
        sdn.delete_flow(f"tun-{tunnel.id}-return")

        # Étape 2: Supprimer le tunnel de la base de données
        db.session.delete(tunnel)
        db.session.commit()
        
        return jsonify({'success': 'Tunnel supprimé avec succès'})