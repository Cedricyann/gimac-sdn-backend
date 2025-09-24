# vpn_orchestrator/routes.py

from flask import Blueprint, request, jsonify
from .models import Member, SecurityPolicy, VpnTunnel, User, Role, FlowRule, AuditLog
from . import db
from .sdn_controller import FloodlightController
from flask_jwt_extended import get_jwt_identity, jwt_required
from .decorators import role_required
from .utils import log_audit
from datetime import datetime, timedelta
import random
import logging

api_bp = Blueprint('api_bp', __name__, url_prefix='/api')

# --- NOUVELLE ROUTE POUR LES STATISTIQUES DU TABLEAU DE BORD ---
@api_bp.route('/dashboard/stats', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def get_dashboard_stats():
    """
    Fournit les statistiques clés pour l'affichage du tableau de bord.
    """
    try:
        # 1. Tunnels Actifs
        active_tunnels_count = VpnTunnel.query.filter_by(status='ACTIVE').count()

        # 2. Commutateurs en ligne (via le contrôleur SDN)
        switches_online_count = 0
        try:
            sdn = FloodlightController()
            success, hosts = sdn.get_hosts()
            if success and hosts:
                # Compte le nombre de switchs uniques auxquels les hôtes sont connectés
                switches_online_count = len(set(h['attachmentPoint'][0]['switchDPID'] for h in hosts if h.get('attachmentPoint')))
        except Exception:
            # En cas d'échec de connexion au contrôleur, on retourne 0
            switches_online_count = 0

        # 3. Trafic Agrégé (SIMULÉ)
        # NOTE : Le modèle de données actuel ne suit pas le trafic.
        # Nous simulons cette valeur pour la démo.
        aggregate_traffic = 2.4 # Gbps (valeur statique pour l'exemple)

        # 4. Alertes Actives (SIMULÉ)
        # NOTE : Il n'y a pas d'entité "Alerte" dans les modèles.
        # Nous simulons cette valeur.
        active_alerts_count = 3

        return jsonify({
            'activeTunnels': active_tunnels_count,
            'onlineSwitches': switches_online_count,
            'aggregateTraffic': aggregate_traffic,
            'activeAlerts': active_alerts_count
        })

    except Exception as e:
        return jsonify({'error': f'Erreur lors de la récupération des statistiques: {str(e)}'}), 500

# --- ✅ NOUVELLES ROUTES POUR LE CONTRÔLEUR SDN ---

@api_bp.route('/sdn/topology', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def get_sdn_topology():
    """
    Récupère les données de topologie (commutateurs et liens) du contrôleur SDN.
    """
    sdn = FloodlightController()
    switches_success, switches_data = sdn.get_switches()
    links_success, links_data = sdn.get_links()

    if not switches_success:
        return jsonify({'error': 'Impossible de récupérer les commutateurs du contrôleur SDN'}), 500
    
    # Formater les nœuds pour React Flow
    nodes = []
    for i, s in enumerate(switches_data):
        nodes.append({
            'id': s['switchDPID'],
            'position': {'x': (i % 3) * 200 + random.randint(-20, 20), 'y': (i // 3) * 150 + random.randint(-20, 20)},
            'data': {'label': f"Switch {s['switchDPID'][-4:]}"}
        })

    # Formater les arêtes pour React Flow
    edges = []
    if links_success:
        unique_edge_ids = set()
        for i, link in enumerate(links_data):
            source = link['src-switch']
            target = link['dst-switch']
            # Créer un identifiant unique pour l'arête pour éviter les doublons
            edge_id = '-'.join(sorted([source, target]))
            if edge_id not in unique_edge_ids:
                edges.append({
                    'id': f"edge-{i}",
                    'source': source,
                    'target': target
                })
                unique_edge_ids.add(edge_id)

    return jsonify({'nodes': nodes, 'edges': edges})

@api_bp.route('/sdn/flow-stats', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def get_sdn_flow_stats():
    """
    Récupère les statistiques agrégées de trafic (octets cumulés) du contrôleur SDN.
    """
    sdn = FloodlightController()
    success, data = sdn.get_flow_stats()

    if not success:
        return jsonify({'error': 'Impossible de récupérer les statistiques de flux'}), 500
    
    # Agréger les données: total d'octets par commutateur
    traffic_stats = {}
    for switch_dpid, switch_info in data.items():
        total_bytes = sum(int(flow['byteCount']) for flow in switch_info.get('flows', []))
        traffic_stats[f"Switch {switch_dpid[-4:]}"] = total_bytes

    return jsonify(traffic_stats)


# --- ROUTES MEMBRES (AVEC PAGINATION) ---
@api_bp.route('/members', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau', 'Utilisateur Final')
def get_members():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)
    
    pagination = Member.query.order_by(Member.nom.asc()).paginate(page=page, per_page=per_page, error_out=False)
    members = pagination.items
    
    return jsonify({
        'items': [member.to_dict() for member in members],
        'total_items': pagination.total,
        'total_pages': pagination.pages,
        'current_page': pagination.page
    })

@api_bp.route('/members/stats', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def get_member_stats():
    total_members = Member.query.count()
    active_members = Member.query.filter_by(status='active').count()
    inactive_members = total_members - active_members
    
    one_week_ago = datetime.utcnow() - timedelta(days=7)
    new_this_week = Member.query.filter(Member.date_created >= one_week_ago).count()
    
    return jsonify({
        'totalMembers': total_members,
        'activeMembers': active_members,
        'inactiveMembers': inactive_members,
        'newThisWeek': new_this_week
    })

@api_bp.route('/members', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def create_member():
    data = request.get_json()
    required_fields = ['nom', 'code', 'ip_simulee', 'joinDate']
    if not all(field in data for field in required_fields):
        return jsonify({'error': 'Données manquantes'}), 400

    try:
        join_date = datetime.fromisoformat(data['joinDate'].replace('Z', '+00:00'))

        new_member = Member(
            nom=data['nom'],
            code=data['code'],
            ip_simulee=data['ip_simulee'],
            date_created=join_date
        )
        db.session.add(new_member)
        db.session.commit()
        
        log_audit(
            action='CREATE_MEMBER',
            details=f'Membre "{new_member.nom}" créé',
            resource_type='MEMBER',
            resource_id=new_member.id
        )
        
        return jsonify(new_member.to_dict()), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur lors de la création: {str(e)}'}), 500

@api_bp.route('/members/<int:member_id>', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau', 'Utilisateur Final')
def get_member(member_id):
    member = Member.query.get_or_404(member_id)
    return jsonify(member.to_dict())

@api_bp.route('/members/<int:member_id>', methods=['PUT'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def update_member(member_id):
    try:
        member = Member.query.get_or_404(member_id)
        data = request.get_json()
        
        member.nom = data.get('nom', member.nom)
        member.code = data.get('code', member.code)
        member.ip_simulee = data.get('ip_simulee', member.ip_simulee)
        member.status = data.get('status', member.status)
        if 'joinDate' in data:
            member.date_created = datetime.fromisoformat(data['joinDate'].replace('Z', '+00:00'))

        db.session.commit()
        
        log_audit(
            action='UPDATE_MEMBER',
            details=f'Membre {member_id} ("{member.nom}") mis à jour',
            resource_type='MEMBER',
            resource_id=member_id
        )
        
        return jsonify(member.to_dict())
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur lors de la mise à jour: {str(e)}'}), 500

@api_bp.route('/members/<int:member_id>', methods=['DELETE'])
@jwt_required()
@role_required('Administrateur Réseau')
def delete_member(member_id):
    try:
        member = Member.query.get_or_404(member_id)
        member_name = member.nom
        
        active_tunnels = VpnTunnel.query.filter(
            ((VpnTunnel.src_member_id == member_id) | (VpnTunnel.dst_member_id == member_id)),
            VpnTunnel.status == 'ACTIVE'
        ).count()
        
        if active_tunnels > 0:
            return jsonify({'error': f'Impossible de supprimer: {active_tunnels} tunnel(s) actif(s) associé(s)'}), 400
        
        db.session.delete(member)
        db.session.commit()
        
        log_audit(
            action='DELETE_MEMBER',
            details=f'Membre "{member_name}" (ID: {member_id}) supprimé',
            resource_type='MEMBER',
            resource_id=member_id
        )
        
        return jsonify({'success': f'Membre "{member_name}" supprimé'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur lors de la suppression: {str(e)}'}), 500

# --- ROUTES TUNNELS (AVEC PAGINATION) ---
@api_bp.route('/tunnels', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau', 'Utilisateur Final')
def get_tunnels():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)
    
    pagination = VpnTunnel.query.order_by(VpnTunnel.date_created.desc()).paginate(page=page, per_page=per_page, error_out=False)
    tunnels = pagination.items

    return jsonify({
        'items': [tunnel.to_dict() for tunnel in tunnels],
        'total_items': pagination.total,
        'total_pages': pagination.pages,
        'current_page': pagination.page
    })

# vpn_orchestrator/routes.py

# ... (les imports restent les mêmes, y compris 'import logging')

@api_bp.route('/tunnels', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def create_tunnel():
    data = request.get_json()
    required_fields = ['nom', 'ipSource', 'ipDest']
    if not data or not all(k in data for k in required_fields):
        return jsonify({'error': f'Les champs {", ".join(required_fields)} sont requis'}), 400

    src_ip = data['ipSource']
    dst_ip = data['ipDest']

    src_member = Member.query.filter_by(ip_simulee=src_ip).first()
    dst_member = Member.query.filter_by(ip_simulee=dst_ip).first()
    if not src_member or not dst_member:
        return jsonify({'error': 'Membre avec IP source ou destination non trouvé dans la base de données'}), 404

    try:
        sdn = FloodlightController()
        success, hosts = sdn.get_hosts()
        if not success:
            return jsonify({'error': f'Impossible de contacter le contrôleur SDN: {hosts}'}), 500
    except Exception as e:
        logging.error(f"Exception lors de la connexion au contrôleur SDN: {e}")
        return jsonify({'error': f'Erreur de connexion au contrôleur SDN: {str(e)}'}), 500

    src_host = next((h for h in hosts if src_ip in h.get('ipv4', [])), None)
    dst_host = next((h for h in hosts if dst_ip in h.get('ipv4', [])), None)

    if not src_host:
        return jsonify({'error': f'Hôte source ({src_ip}) non découvert. Assurez-vous qu\'il est actif.'}), 404
    if not dst_host:
        return jsonify({'error': f'Hôte destination ({dst_ip}) non découvert. Assurez-vous qu\'il est actif.'}), 404

    src_ap = src_host.get('attachmentPoint')
    dst_ap = dst_host.get('attachmentPoint')

    if not src_ap or not src_ap[0]:
        return jsonify({'error': f'Point de connexion de l\'hôte source ({src_ip}) inconnu. Générez du trafic.'}), 500
    if not dst_ap or not dst_ap[0]:
        return jsonify({'error': f'Point de connexion de l\'hôte destination ({dst_ip}) inconnu. Générez du trafic.'}), 500

    # ✅ CORRECTION FINALE : Utilisation de 'switch' au lieu de 'switchDPID'
    src_switch = src_ap[0].get('switch')
    src_port = src_ap[0].get('port')
    dst_switch = dst_ap[0].get('switch')
    dst_port = dst_ap[0].get('port')

    if not all([src_switch, src_port, dst_switch, dst_port]):
        return jsonify({'error': 'Données de connexion (switch/port) incomplètes dans la réponse du contrôleur.'}), 500

    if src_switch != dst_switch:
        return jsonify({'error': f'Création de tunnel entre switches différents non supportée (Source: {src_switch[-4:]}, Dest: {dst_switch[-4:]})'}), 400

    switch_dpid = src_switch

    new_tunnel = VpnTunnel(nom=data['nom'], description=data.get('description'), protocol=data.get('protocol', 'ANY').upper(), source_port=data.get('sourcePort'), destination_port=data.get('destPort'), src_member_id=src_member.id, dst_member_id=dst_member.id, policy_id=data.get('policy_id') or None, status='PENDING')
    db.session.add(new_tunnel)
    db.session.commit()
    flow_forward = {"switch": switch_dpid, "name": f"tun-{new_tunnel.id}-forward", "priority": "32768", "ipv4_src": src_ip, "ipv4_dst": dst_ip, "eth_type": "0x0800", "actions": f"output={dst_port}"}
    flow_return = {"switch": switch_dpid, "name": f"tun-{new_tunnel.id}-return", "priority": "32768", "ipv4_src": dst_ip, "ipv4_dst": src_ip, "eth_type": "0x0800", "actions": f"output={src_port}"}
    protocol_map = {'TCP': '6', 'UDP': '17', 'ICMP': '1'}
    if new_tunnel.protocol in protocol_map:
        flow_forward["nw_proto"] = protocol_map[new_tunnel.protocol]
        flow_return["nw_proto"] = protocol_map[new_tunnel.protocol]
    if new_tunnel.source_port:
        flow_forward["tp_src"] = str(new_tunnel.source_port)
        flow_return["tp_dst"] = str(new_tunnel.source_port)
    if new_tunnel.destination_port:
        flow_forward["tp_dst"] = str(new_tunnel.destination_port)
        flow_return["tp_src"] = str(new_tunnel.destination_port)
    fwd_ok, _ = sdn.push_flow(flow_forward)
    ret_ok, _ = sdn.push_flow(flow_return)
    if fwd_ok and ret_ok:
        new_tunnel.status = 'ACTIVE'
        db.session.commit()
        log_audit('CREATE_TUNNEL', f'Tunnel "{new_tunnel.nom}" créé', 'TUNNEL', new_tunnel.id)
        return jsonify(new_tunnel.to_dict()), 201
    else:
        if fwd_ok: sdn.delete_flow(flow_forward['name'])
        if ret_ok: sdn.delete_flow(flow_return['name'])
        db.session.delete(new_tunnel)
        db.session.commit()
        return jsonify({'error': 'Échec de la configuration des règles de flux SDN'}), 500
@api_bp.route('/tunnels/<int:tunnel_id>', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau', 'Utilisateur Final')
def get_single_tunnel(tunnel_id):
    tunnel = VpnTunnel.query.get_or_404(tunnel_id)
    return jsonify(tunnel.to_dict())

@api_bp.route('/tunnels/<int:tunnel_id>', methods=['PUT'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def update_tunnel(tunnel_id):
    try:
        tunnel = VpnTunnel.query.get_or_404(tunnel_id)
        data = request.get_json()
        
        tunnel.nom = data.get('nom', tunnel.nom)
        tunnel.description = data.get('description', tunnel.description)
        tunnel.protocol = data.get('protocol', tunnel.protocol).upper()
        tunnel.source_port = data.get('sourcePort', tunnel.source_port)
        tunnel.destination_port = data.get('destPort', tunnel.destination_port)
        tunnel.policy_id = data.get('policy_id', tunnel.policy_id)

        db.session.commit()
        
        log_audit(
            action='UPDATE_TUNNEL',
            details=f'Tunnel {tunnel_id} ("{tunnel.nom}") mis à jour.',
            resource_type='TUNNEL',
            resource_id=tunnel_id
        )
        return jsonify(tunnel.to_dict())
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur lors de la mise à jour: {str(e)}'}), 500

@api_bp.route('/tunnels/<int:tunnel_id>', methods=['DELETE'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def delete_tunnel(tunnel_id):
    try:
        tunnel = VpnTunnel.query.get_or_404(tunnel_id)
        tunnel_name = tunnel.nom
        
        sdn = FloodlightController()
        sdn.delete_flow(f"tun-{tunnel.id}-forward")
        sdn.delete_flow(f"tun-{tunnel.id}-return")
        
        if tunnel.policy_id:
            policy = SecurityPolicy.query.get(tunnel.policy_id)
            if policy and hasattr(policy, 'rules') and policy.rules:
                for rule in policy.rules:
                    sdn.delete_flow(f"tun-{tunnel.id}-allow-fwd-{rule.id}")
                    sdn.delete_flow(f"tun-{tunnel.id}-allow-ret-{rule.id}")

        db.session.delete(tunnel)
        db.session.commit()
        
        log_audit(
            action='DELETE_TUNNEL',
            details=f'Tunnel "{tunnel_name}" (ID: {tunnel_id}) supprimé',
            resource_type='TUNNEL',
            resource_id=tunnel_id
        )
        return jsonify({'success': f'Tunnel "{tunnel_name}" supprimé avec succès'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur lors de la suppression: {str(e)}'}), 500

@api_bp.route('/tunnels/<int:tunnel_id>/status', methods=['PUT'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def update_tunnel_status(tunnel_id):
    try:
        tunnel = VpnTunnel.query.get_or_404(tunnel_id)
        data = request.get_json()

        if 'status' not in data or data['status'] not in ['ACTIVE', 'INACTIVE']:
            return jsonify({'error': 'Le statut doit être "ACTIVE" ou "INACTIVE"'}), 400

        new_status = data['status']
        old_status = tunnel.status
        
        if tunnel.status == new_status:
            return jsonify(tunnel.to_dict())

        src_member = Member.query.get(tunnel.src_member_id)
        dst_member = Member.query.get(tunnel.dst_member_id)
        
        if not src_member or not dst_member:
            return jsonify({'error': 'Membres associés au tunnel introuvables'}), 404

        src_ip = src_member.ip_simulee
        dst_ip = dst_member.ip_simulee
        if not src_ip or not dst_ip:
             return jsonify({'error': 'Les membres associés au tunnel doivent avoir des IPs simulées'}), 400

        sdn = FloodlightController()
        
        if new_status == 'ACTIVE':
            try:
                success, hosts = sdn.get_hosts()
                if not success:
                    return jsonify({'error': 'Impossible de contacter le contrôleur SDN pour réactiver le tunnel'}), 500
            except Exception as e:
                return jsonify({'error': f'Erreur de connexion au contrôleur SDN: {str(e)}'}), 500

            src_host = next((h for h in hosts if src_ip in h.get('ipv4', [])), None)
            dst_host = next((h for h in hosts if dst_ip in h.get('ipv4', [])), None)

            if not src_host or not dst_host:
                return jsonify({'error': 'Hôte source ou destination non découvert. Impossible de réactiver le tunnel.'}), 404
            
            try:
                src_switch = src_host['attachmentPoint'][0]['switchDPID']
                dst_switch = dst_host['attachmentPoint'][0]['switchDPID']
            
                if src_switch != dst_switch:
                    return jsonify({'error': 'Réactivation de tunnel entre switches différents non supportée'}), 400

                switch_dpid = src_switch
                src_port = src_host['attachmentPoint'][0]['port']
                dst_port = dst_host['attachmentPoint'][0]['port']
            
            except (KeyError, IndexError) as e:
                return jsonify({'error': f'Informations de connexion des hôtes incomplètes, impossible de réactiver: {str(e)}'}), 500
            
            flow_forward = {
                "switch": switch_dpid,
                "name": f"tun-{tunnel.id}-forward",
                "priority": "32768",
                "ipv4_src": src_ip,
                "ipv4_dst": dst_ip,
                "eth_type": "0x0800",
                "actions": f"output={dst_port}"
            }
            flow_return = {
                "switch": switch_dpid,
                "name": f"tun-{tunnel.id}-return",
                "priority": "32768",
                "ipv4_src": dst_ip,
                "ipv4_dst": src_ip,
                "eth_type": "0x0800",
                "actions": f"output={src_port}"
            }
            
            success_fwd, _ = sdn.push_flow(flow_forward)
            success_ret, _ = sdn.push_flow(flow_return)
            
            if not (success_fwd and success_ret):
                if success_fwd: sdn.delete_flow(flow_forward['name'])
                if success_ret: sdn.delete_flow(flow_return['name'])
                return jsonify({'error': 'Échec de la réactivation du tunnel sur le réseau SDN'}), 500

        elif new_status == 'INACTIVE':
            sdn.delete_flow(f"tun-{tunnel.id}-forward")
            sdn.delete_flow(f"tun-{tunnel.id}-return")

            if tunnel.policy_id:
                policy = SecurityPolicy.query.get(tunnel.policy_id)
                if policy and hasattr(policy, 'rules') and policy.rules:
                    for rule in policy.rules:
                        sdn.delete_flow(f"tun-{tunnel.id}-allow-fwd-{rule.id}")
                        sdn.delete_flow(f"tun-{tunnel.id}-allow-ret-{rule.id}")

        tunnel.status = new_status
        db.session.commit()
        
        log_audit(
            action='UPDATE_TUNNEL_STATUS',
            details=f'Statut du tunnel "{tunnel.nom}" changé de {old_status} à {new_status}',
            resource_type='TUNNEL',
            resource_id=tunnel_id
        )
        
        return jsonify(tunnel.to_dict())
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur lors du changement de statut: {str(e)}'}), 500

# --- ROUTES POLITIQUES (AVEC PAGINATION) ---
@api_bp.route('/policies', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau')
def create_policy():
    data = request.get_json()
    if not data or 'nom' not in data or 'rules' not in data:
        return jsonify({'error': 'Les champs nom et rules sont requis'}), 400

    new_policy = SecurityPolicy(
        nom=data['nom'],
        description=data.get('description')
    )
    
    for rule_data in data['rules']:
        new_rule = FlowRule(
            action=rule_data.get('action', 'Autoriser'),
            protocol=rule_data.get('protocol', 'ANY'),
            source_port=rule_data.get('sourcePort', '*'),
            dest_port=rule_data.get('destPort', '*')
        )
        new_policy.rules.append(new_rule)

    try:
        db.session.add(new_policy)
        db.session.commit()
        log_audit('CREATE_POLICY', f'Politique de sécurité "{new_policy.nom}" créée', 'POLICY', new_policy.id)
        return jsonify(new_policy.to_dict(include_rules=True)), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@api_bp.route('/policies', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau', 'Utilisateur Final')
def get_policies():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)

    pagination = SecurityPolicy.query.order_by(SecurityPolicy.nom.asc()).paginate(page=page, per_page=per_page, error_out=False)
    policies = pagination.items

    return jsonify({
        'items': [p.to_dict() for p in policies],
        'total_items': pagination.total,
        'total_pages': pagination.pages,
        'current_page': pagination.page
    })

@api_bp.route('/policies/<int:policy_id>', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau', 'Utilisateur Final')
def get_policy(policy_id):
    policy = SecurityPolicy.query.get_or_404(policy_id)
    return jsonify(policy.to_dict(include_rules=True))

@api_bp.route('/policies/<int:policy_id>', methods=['PUT'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def update_policy(policy_id):
    policy = SecurityPolicy.query.get_or_404(policy_id)
    data = request.get_json()

    policy.nom = data.get('nom', policy.nom)
    policy.description = data.get('description', policy.description)

    policy.rules.clear()
    for rule_data in data.get('rules', []):
        new_rule = FlowRule(
            action=rule_data.get('action', 'Autoriser'),
            protocol=rule_data.get('protocol', 'ANY'),
            source_port=rule_data.get('sourcePort', '*'),
            dest_port=rule_data.get('destPort', '*')
        )
        policy.rules.append(new_rule)
    
    try:
        db.session.commit()
        log_audit('UPDATE_POLICY', f'Politique de sécurité "{policy.nom}" mise à jour', 'POLICY', policy.id)
        return jsonify(policy.to_dict(include_rules=True)), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@api_bp.route('/policies/<int:policy_id>', methods=['DELETE'])
@jwt_required()
@role_required('Administrateur Réseau')
def delete_policy(policy_id):
    policy = SecurityPolicy.query.get_or_404(policy_id)
    
    if policy.tunnels_count > 0:
        return jsonify({'error': f'Impossible de supprimer: cette politique est utilisée par {policy.tunnels_count} tunnel(s).'}), 400

    try:
        policy_name = policy.nom
        db.session.delete(policy)
        db.session.commit()
        log_audit('DELETE_POLICY', f'Politique de sécurité "{policy_name}" supprimée', 'POLICY', policy_id)
        return jsonify({'message': 'Politique supprimée avec succès'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

# --- ROUTES GESTION UTILISATEURS (ADMIN, AVEC PAGINATION) ---

@api_bp.route('/users/', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau')
def get_users():
    """Récupère la liste paginée de tous les utilisateurs."""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)
    
    pagination = User.query.order_by(User.username.asc()).paginate(page=page, per_page=per_page, error_out=False)
    users = pagination.items
    
    return jsonify({
        'items': [user.to_dict() for user in users],
        'total_items': pagination.total,
        'total_pages': pagination.pages,
        'current_page': pagination.page
    })

@api_bp.route('/users/', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau')
def create_user():
    """Crée un nouvel utilisateur (logique déplacée depuis /auth/register)."""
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
    
    log_audit('CREATE_USER', f'Utilisateur "{new_user.username}" créé avec le rôle "{role.name}"', 'USER', new_user.id)
    return jsonify(new_user.to_dict()), 201

@api_bp.route('/users/<int:user_id>', methods=['PUT'])
@jwt_required()
@role_required('Administrateur Réseau')
def update_user(user_id):
    """Met à jour le rôle et/ou le mot de passe d'un utilisateur."""
    user = User.query.get_or_404(user_id)
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'Données manquantes'}), 400
    
    # Mise à jour du rôle
    if 'role_name' in data and data['role_name'] != (user.role.name if user.role else None):
        role = Role.query.filter_by(name=data['role_name']).first()
        if not role:
            return jsonify({'error': f"Le rôle '{data['role_name']}' est invalide"}), 404
        user.role = role
        log_audit('UPDATE_USER_ROLE', f'Le rôle de "{user.username}" a été changé en "{role.name}"', 'USER', user.id)

    # Mise à jour du mot de passe (si fourni et non vide)
    if 'password' in data and data['password']:
        user.set_password(data['password'])
        log_audit('UPDATE_USER_PASSWORD', f'Le mot de passe de "{user.username}" a été changé', 'USER', user.id)
    
    db.session.commit()
    return jsonify(user.to_dict())

@api_bp.route('/users/<int:user_id>', methods=['DELETE'])
@jwt_required()
@role_required('Administrateur Réseau')
def delete_user(user_id):
    """Supprime un utilisateur."""
    current_user_id = int(get_jwt_identity())
    if user_id == current_user_id:
        return jsonify({'error': 'Vous ne pouvez pas supprimer votre propre compte'}), 403

    user = User.query.get_or_404(user_id)
    username = user.username
    db.session.delete(user)
    db.session.commit()
    
    log_audit('DELETE_USER', f'L\'utilisateur "{username}" (ID: {user_id}) a été supprimé', 'USER', user_id)
    return jsonify({'message': f'Utilisateur "{username}" supprimé avec succès'})


# --- ROUTE POUR LES RÔLES ---

@api_bp.route('/roles/', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def get_roles():
    """Récupère la liste de tous les rôles disponibles."""
    roles = Role.query.all()
    return jsonify([role.to_dict() for role in roles])


# --- ROUTE LOGS D'AUDIT (AVEC PAGINATION) ---
@api_bp.route('/audit-logs', methods=['GET'])
@jwt_required()
@role_required('Auditeur', 'Administrateur Réseau')
def get_audit_logs():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int) # On peut afficher plus de logs par page
    
    pagination = AuditLog.query.order_by(AuditLog.timestamp.desc()).paginate(page=page, per_page=per_page, error_out=False)
    logs = pagination.items
    
    return jsonify({
        'items': [log.to_dict() for log in logs],
        'total_items': pagination.total,
        'total_pages': pagination.pages,
        'current_page': pagination.page
    })