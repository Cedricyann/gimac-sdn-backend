from flask import Blueprint, request, jsonify
from .models import Member, SecurityPolicy, VpnTunnel, User, FlowRule
from . import db
from .sdn_controller import FloodlightController
from flask_jwt_extended import create_access_token, get_jwt_identity, jwt_required
from .decorators import role_required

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

# Dans app/routes.py

# Dans app/routes.py

@api_bp.route('/tunnels', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def create_tunnel():
    data = request.get_json()
    
    # Validation des données d'entrée
    if not data:
        return jsonify({'error': 'Aucune donnée fournie'}), 400
    
    if not all(k in data for k in ['nom', 'src_member_id', 'dst_member_id']):
        return jsonify({'error': 'Les champs nom, src_member_id, dst_member_id sont requis'}), 400

    try:
        # Étape 1: Vérification et récupération des membres
        src_member = Member.query.get(data['src_member_id'])
        if not src_member:
            return jsonify({'error': f'Membre source avec ID {data["src_member_id"]} non trouvé'}), 404
            
        dst_member = Member.query.get(data['dst_member_id'])
        if not dst_member:
            return jsonify({'error': f'Membre destination avec ID {data["dst_member_id"]} non trouvé'}), 404

        # Vérification des IPs simulées
        src_ip = src_member.ip_simulee
        dst_ip = dst_member.ip_simulee
        
        if not src_ip or not dst_ip:
            return jsonify({'error': 'Les membres doivent avoir des IPs simulées définies'}), 400

        # Étape 2: Connexion et découverte des hôtes via le contrôleur SDN
        try:
            sdn = FloodlightController()
            success, hosts = sdn.get_hosts()
            if not success:
                return jsonify({'error': 'Impossible de contacter le contrôleur SDN'}), 500
        except Exception as e:
            return jsonify({'error': f'Erreur de connexion au contrôleur SDN: {str(e)}'}), 500

        # Étape 3: Recherche des hôtes source et destination
        src_host = next((h for h in hosts if src_ip in h.get('ipv4', [])), None)
        dst_host = next((h for h in hosts if dst_ip in h.get('ipv4', [])), None)

        if not src_host:
            return jsonify({'error': f'Hôte source avec IP {src_ip} non découvert par le contrôleur'}), 404
        if not dst_host:
            return jsonify({'error': f'Hôte destination avec IP {dst_ip} non découvert par le contrôleur'}), 404

        # Vérification que les hôtes sont sur le même switch
        try:
            src_switch = src_host['attachmentPoint'][0]['switchDPID']
            dst_switch = dst_host['attachmentPoint'][0]['switchDPID']
            
            if src_switch != dst_switch:
                return jsonify({'error': 'Création de tunnel entre switches différents non supportée'}), 400

            switch_dpid = src_switch
            src_port = src_host['attachmentPoint'][0]['port']
            dst_port = dst_host['attachmentPoint'][0]['port']
            
        except (KeyError, IndexError) as e:
            return jsonify({'error': f'Informations de connexion des hôtes incomplètes: {str(e)}'}), 500

        # Étape 4: Validation de la politique de sécurité si fournie
        policy = None
        policy_id = data.get('policy_id')
        if policy_id:
            policy = SecurityPolicy.query.get(policy_id)
            if not policy:
                return jsonify({'error': f'Politique de sécurité avec ID {policy_id} non trouvée'}), 404

        # Étape 5: Création du tunnel en base de données
        new_tunnel = VpnTunnel(
            nom=data['nom'],
            src_member_id=data['src_member_id'],
            dst_member_id=data['dst_member_id'],
            policy_id=policy_id,
            status='PENDING'
        )
        
        db.session.add(new_tunnel)
        db.session.commit()

        # Étape 6: Configuration des règles de flux SDN
        flows_created = []  # Pour le rollback en cas d'erreur
        all_flows_pushed = True
        
        try:
            if policy and hasattr(policy, 'rules') and policy.rules:
                # Gestion des politiques avec règles spécifiques
                for rule in policy.rules:
                    if rule.action.upper() == 'ALLOW':
                        protocol_map = {'TCP': '6', 'UDP': '17', 'ICMP': '1'}
                        protocol_value = protocol_map.get(rule.protocol.upper(), '6')

                        flow_forward = {
                            "switch": switch_dpid,
                            "name": f"tun-{new_tunnel.id}-allow-fwd-{rule.id}",
                            "priority": "33000",
                            "ipv4_src": src_ip,
                            "ipv4_dst": dst_ip,
                            "eth_type": "0x0800",
                            "nw_proto": protocol_value,
                            "tp_dst": str(rule.port),
                            "actions": f"output={dst_port}"
                        }
                        
                        flow_return = {
                            "switch": switch_dpid,
                            "name": f"tun-{new_tunnel.id}-allow-ret-{rule.id}",
                            "priority": "33000",
                            "ipv4_src": dst_ip,
                            "ipv4_dst": src_ip,
                            "eth_type": "0x0800",
                            "nw_proto": protocol_value,
                            "tp_src": str(rule.port),
                            "actions": f"output={src_port}"
                        }

                        fwd_ok, fwd_msg = sdn.push_flow(flow_forward)
                        if fwd_ok:
                            flows_created.append(f"tun-{new_tunnel.id}-allow-fwd-{rule.id}")
                        else:
                            all_flows_pushed = False
                            print(f"Erreur création flux forward: {fwd_msg}")
                            break

                        ret_ok, ret_msg = sdn.push_flow(flow_return)
                        if ret_ok:
                            flows_created.append(f"tun-{new_tunnel.id}-allow-ret-{rule.id}")
                        else:
                            all_flows_pushed = False
                            print(f"Erreur création flux return: {ret_msg}")
                            break
            else:
                # Aucune politique spécifiée : autoriser tout le trafic
                flow_forward = {
                    "switch": switch_dpid,
                    "name": f"tun-{new_tunnel.id}-forward",
                    "priority": "32768",
                    "ipv4_src": src_ip,
                    "ipv4_dst": dst_ip,
                    "eth_type": "0x0800",
                    "actions": f"output={dst_port}"
                }
                
                flow_return = {
                    "switch": switch_dpid,
                    "name": f"tun-{new_tunnel.id}-return",
                    "priority": "32768",
                    "ipv4_src": dst_ip,
                    "ipv4_dst": src_ip,
                    "eth_type": "0x0800",
                    "actions": f"output={src_port}"
                }

                fwd_ok, fwd_msg = sdn.push_flow(flow_forward)
                if fwd_ok:
                    flows_created.append(f"tun-{new_tunnel.id}-forward")
                else:
                    all_flows_pushed = False
                    print(f"Erreur création flux forward: {fwd_msg}")

                if all_flows_pushed:
                    ret_ok, ret_msg = sdn.push_flow(flow_return)
                    if ret_ok:
                        flows_created.append(f"tun-{new_tunnel.id}-return")
                    else:
                        all_flows_pushed = False
                        print(f"Erreur création flux return: {ret_msg}")

        except Exception as flow_error:
            all_flows_pushed = False
            print(f"Erreur lors de la configuration des flux: {str(flow_error)}")

        # Étape 7: Finalisation selon le résultat
        if all_flows_pushed:
            new_tunnel.status = 'ACTIVE'
            db.session.commit()
            return jsonify(new_tunnel.to_dict()), 201
        else:
            # Rollback : supprimer les flux créés et le tunnel
            for flow_name in flows_created:
                try:
                    sdn.delete_flow(flow_name)
                except Exception as cleanup_error:
                    print(f"Erreur lors du nettoyage du flux {flow_name}: {str(cleanup_error)}")
            
            db.session.delete(new_tunnel)
            db.session.commit()
            return jsonify({'error': 'Échec de la configuration des règles de flux sur le réseau SDN'}), 500

    except Exception as e:
        # Rollback général en cas d'erreur inattendue
        try:
            db.session.rollback()
        except:
            pass
        return jsonify({'error': f'Erreur inattendue lors de la création du tunnel: {str(e)}'}), 500
    data = request.get_json()
    
    # Vérification : on attend les IDs des membres
    if not data or not all(k in data for k in ['nom', 'src_member_id', 'dst_member_id']):
        return jsonify({'error': 'Les champs nom, src_member_id et dst_member_id sont requis'}), 400

    try:
        # Étape 1: Récupérer les membres depuis la base de données
        src_member = db.get_or_404(Member, data['src_member_id'])
        dst_member = db.get_or_404(Member, data['dst_member_id'])

        # On récupère les IPs à partir des objets Member
        src_ip = src_member.ip_simulee
        dst_ip = dst_member.ip_simulee

        if not src_ip or not dst_ip:
            return jsonify({'error': 'Les membres doivent avoir des IPs simulées définies'}), 400

        # Étape 2: Découverte des hôtes via le contrôleur
        sdn = FloodlightController()
        success, hosts = sdn.get_hosts()
        if not success:
            return jsonify({'error': 'Impossible de contacter le contrôleur SDN'}), 500

        # Trouver les hôtes source et destination
        src_host = next((h for h in hosts if src_ip in h.get('ipv4', [])), None)
        dst_host = next((h for h in hosts if dst_ip in h.get('ipv4', [])), None)

        if not src_host or not dst_host:
            return jsonify({'error': f"Hôte source ({src_ip}) ou destination ({dst_ip}) non découvert par le contrôleur"}), 404

        # Vérifier que les hôtes sont sur le même switch
        if src_host['attachmentPoint'][0]['switchDPID'] != dst_host['attachmentPoint'][0]['switchDPID']:
            return jsonify({'error': 'La création de tunnel entre différents switches n\'est pas encore supportée'}), 400

        switch_dpid = src_host['attachmentPoint'][0]['switchDPID']
        src_port = src_host['attachmentPoint'][0]['port']
        dst_port = dst_host['attachmentPoint'][0]['port']

        # Étape 3: Créer le tunnel en BDD
        new_tunnel = VpnTunnel(
            nom=data['nom'],
            src_member_id=data['src_member_id'],
            dst_member_id=data['dst_member_id'],
            policy_id=data.get('policy_id'),
            status='PENDING'
        )
        db.session.add(new_tunnel)
        db.session.commit()

        # Étape 4: Pousser les règles de flux dynamiques
        flow_forward = {
            "switch": switch_dpid,
            "name": f"tun-{new_tunnel.id}-forward",
            "priority": "32768",
            "ipv4_src": src_ip,
            "ipv4_dst": dst_ip,
            "eth_type": "0x0800",
            "actions": f"output={dst_port}"
        }
        flow_return = {
            "switch": switch_dpid,
            "name": f"tun-{new_tunnel.id}-return",
            "priority": "32768",
            "ipv4_src": dst_ip,
            "ipv4_dst": src_ip,
            "eth_type": "0x0800",
            "actions": f"output={src_port}"
        }

        success_fwd, _ = sdn.push_flow(flow_forward)
        success_ret, _ = sdn.push_flow(flow_return)

        # Étape 5: Mettre à jour le statut final
        if success_fwd and success_ret:
            new_tunnel.status = 'ACTIVE'
            db.session.commit()
            return jsonify(new_tunnel.to_dict()), 201
        else:
            # Rollback en cas d'échec
            sdn.delete_flow(f"tun-{new_tunnel.id}-forward")
            sdn.delete_flow(f"tun-{new_tunnel.id}-return")
            db.session.delete(new_tunnel)
            db.session.commit()
            return jsonify({'error': 'Échec de la configuration du tunnel sur le réseau SDN'}), 500
            
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur lors de la création du tunnel: {str(e)}'}), 500
@api_bp.route('/tunnels/<int:tunnel_id>', methods=['DELETE'])
# NOUVELLE VERSION (CORRIGÉE)
@api_bp.route('/tunnels/<int:tunnel_id>', methods=['GET', 'DELETE'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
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

        # Dans app/routes.py, ajoutez cette nouvelle fonction

@api_bp.route('/tunnels/<int:tunnel_id>/status', methods=['PUT'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def update_tunnel_status(tunnel_id):
    tunnel = db.get_or_404(VpnTunnel, tunnel_id)
    data = request.get_json()

    if 'status' not in data or data['status'] not in ['ACTIVE', 'INACTIVE']:
        return jsonify({'error': 'Le statut doit être "ACTIVE" ou "INACTIVE"'}), 400

    new_status = data['status']
    # On ne fait rien si le statut demandé est déjà le statut actuel
    if tunnel.status == new_status:
        return jsonify(tunnel.to_dict())

    sdn = FloodlightController()
    
    if new_status == 'ACTIVE':
        # On recrée les règles de flux, comme dans la fonction create_tunnel
        print(f"INFO: Activation du tunnel {tunnel.id}...")
        flow_forward = {
            "switch":"00:00:00:00:00:00:00:01",
            "name":f"tun-{tunnel.id}-forward",
            "priority":"32768",
            "ipv4_src":tunnel.src_ip,
            "ipv4_dst":tunnel.dst_ip,
            "eth_type":"0x0800",
            "actions":"output=2"
        }
        flow_return = {
            "switch":"00:00:00:00:00:00:00:01",
            "name":f"tun-{tunnel.id}-return",
            "priority":"32768",
            "ipv4_src":tunnel.dst_ip,
            "ipv4_dst":tunnel.src_ip,
            "eth_type":"0x0800",
            "actions":"output=1"
        }
        success_fwd, _ = sdn.push_flow(flow_forward)
        success_ret, _ = sdn.push_flow(flow_return)
        
        if not (success_fwd and success_ret):
            return jsonify({'error': 'Échec de l\'activation du tunnel sur le réseau SDN'}), 500

    elif new_status == 'INACTIVE':
        # On supprime les règles de flux
        print(f"INFO: Désactivation du tunnel {tunnel.id}...")
        sdn.delete_flow(f"tun-{tunnel.id}-forward")
        sdn.delete_flow(f"tun-{tunnel.id}-return")

    # Si tout s'est bien passé, on met à jour la base de données
    tunnel.status = new_status
    db.session.commit()
    
    return jsonify(tunnel.to_dict())
@api_bp.route('/policies', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau')
def create_policy():
    data = request.get_json()
    if not data or 'nom' not in data:
        return jsonify({'error': 'Le champ nom est requis'}), 400

    new_policy = SecurityPolicy(nom=data['nom'])
    db.session.add(new_policy)
    db.session.commit()
    return jsonify(new_policy.to_dict()), 201

@api_bp.route('/policies', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau') # Les opérateurs peuvent voir les politiques
def get_policies():
    policies = SecurityPolicy.query.all()
    return jsonify([p.to_dict() for p in policies])

@api_bp.route('/policies/<int:policy_id>/rules', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau')
def add_rule_to_policy(policy_id):
    policy = db.get_or_404(SecurityPolicy, policy_id)
    data = request.get_json()
    if not data or not all(k in data for k in ['action', 'protocol', 'port']):
        return jsonify({'error': 'Les champs action, protocol, et port sont requis'}), 400

    new_rule = FlowRule(
        policy_id=policy.id,
        action=data['action'].upper(),
        protocol=data['protocol'].upper(),
        port=data['port']
    )
    db.session.add(new_rule)
    db.session.commit()
    return jsonify(new_rule.to_dict()), 201