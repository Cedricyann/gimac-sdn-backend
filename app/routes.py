from flask import Blueprint, request, jsonify
from .models import Member, SecurityPolicy, VpnTunnel, User, FlowRule, AuditLog
from . import db
from .sdn_controller import FloodlightController
from flask_jwt_extended import create_access_token, get_jwt_identity, jwt_required
from .decorators import role_required
from .utils import log_audit

# Créer un Blueprint pour regrouper nos routes d'API
api_bp = Blueprint('api_bp', __name__, url_prefix='/api')

@api_bp.route('/members', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau', 'Utilisateur Final')
def get_members():
    members = Member.query.all()
    return jsonify([member.to_dict() for member in members])

@api_bp.route('/members', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def create_member():
    data = request.get_json()
    if not data or not 'nom' in data or not 'code' in data:
        return jsonify({'error': 'Données manquantes'}), 400

    try:
        new_member = Member(
            nom=data['nom'],
            code=data['code'],
            ip_simulee=data.get('ip_simulee')
        )
        db.session.add(new_member)
        db.session.commit()
        
        # Log d'audit
        log_audit(
            action='CREATE_MEMBER',
            details=f'Membre "{new_member.nom}" créé avec le code {new_member.code}',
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
        
        old_data = {'nom': member.nom, 'code': member.code, 'ip_simulee': member.ip_simulee}
        
        member.nom = data.get('nom', member.nom)
        member.code = data.get('code', member.code)
        member.ip_simulee = data.get('ip_simulee', member.ip_simulee)
        
        db.session.commit()
        
        # Log d'audit
        log_audit(
            action='UPDATE_MEMBER',
            details=f'Membre {member_id} mis à jour: {old_data} -> nouveau nom: "{member.nom}"',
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
        
        # Vérifier s'il y a des tunnels actifs
        active_tunnels = VpnTunnel.query.filter(
            ((VpnTunnel.src_member_id == member_id) | (VpnTunnel.dst_member_id == member_id)),
            VpnTunnel.status == 'ACTIVE'
        ).count()
        
        if active_tunnels > 0:
            return jsonify({'error': f'Impossible de supprimer: {active_tunnels} tunnel(s) actif(s) associé(s)'}), 400
        
        db.session.delete(member)
        db.session.commit()
        
        # Log d'audit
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

@api_bp.route('/tunnels', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau', 'Utilisateur Final')
def get_tunnels():
    tunnels = VpnTunnel.query.all()
    return jsonify([tunnel.to_dict() for tunnel in tunnels])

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
            
            # Log d'audit avec indentation correcte
            log_audit(
                action='CREATE_TUNNEL',
                details=f'Tunnel "{new_tunnel.nom}" créé entre {src_member.nom} et {dst_member.nom}',
                resource_type='TUNNEL',
                resource_id=new_tunnel.id
            )
            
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

        old_data = {'nom': tunnel.nom, 'status': tunnel.status}
        
        # Mettre à jour les champs si fournis dans la requête
        tunnel.nom = data.get('nom', tunnel.nom)
        tunnel.status = data.get('status', tunnel.status)
        tunnel.policy_id = data.get('policy_id', tunnel.policy_id)

        db.session.commit()
        
        # Log d'audit
        log_audit(
            action='UPDATE_TUNNEL',
            details=f'Tunnel {tunnel_id} mis à jour: {old_data}',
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
        
        # Étape 1: Supprimer les règles de flux du réseau
        sdn = FloodlightController()
        sdn.delete_flow(f"tun-{tunnel.id}-forward")
        sdn.delete_flow(f"tun-{tunnel.id}-return")
        
        # Si le tunnel utilise des politiques, supprimer aussi ces flux
        if tunnel.policy_id:
            policy = SecurityPolicy.query.get(tunnel.policy_id)
            if policy and hasattr(policy, 'rules') and policy.rules:
                for rule in policy.rules:
                    sdn.delete_flow(f"tun-{tunnel.id}-allow-fwd-{rule.id}")
                    sdn.delete_flow(f"tun-{tunnel.id}-allow-ret-{rule.id}")

        # Étape 2: Supprimer le tunnel de la base de données
        db.session.delete(tunnel)
        db.session.commit()
        
        # Log d'audit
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
        
        # On ne fait rien si le statut demandé est déjà le statut actuel
        if tunnel.status == new_status:
            return jsonify(tunnel.to_dict())

        # Récupérer les membres pour les IPs
        src_member = Member.query.get(tunnel.src_member_id)
        dst_member = Member.query.get(tunnel.dst_member_id)
        
        if not src_member or not dst_member:
            return jsonify({'error': 'Membres associés au tunnel introuvables'}), 404

        sdn = FloodlightController()
        
        if new_status == 'ACTIVE':
            # Réactivation du tunnel
            print(f"INFO: Activation du tunnel {tunnel.id}...")
            
            # Utiliser les vraies IPs des membres
            src_ip = src_member.ip_simulee
            dst_ip = dst_member.ip_simulee
            
            flow_forward = {
                "switch": "00:00:00:00:00:00:00:01",  # TODO: dynamique
                "name": f"tun-{tunnel.id}-forward",
                "priority": "32768",
                "ipv4_src": src_ip,
                "ipv4_dst": dst_ip,
                "eth_type": "0x0800",
                "actions": "output=2"  # TODO: dynamique
            }
            flow_return = {
                "switch": "00:00:00:00:00:00:00:01",  # TODO: dynamique
                "name": f"tun-{tunnel.id}-return",
                "priority": "32768",
                "ipv4_src": dst_ip,
                "ipv4_dst": src_ip,
                "eth_type": "0x0800",
                "actions": "output=1"  # TODO: dynamique
            }
            
            success_fwd, _ = sdn.push_flow(flow_forward)
            success_ret, _ = sdn.push_flow(flow_return)
            
            if not (success_fwd and success_ret):
                return jsonify({'error': 'Échec de l\'activation du tunnel sur le réseau SDN'}), 500

        elif new_status == 'INACTIVE':
            # Désactivation du tunnel
            print(f"INFO: Désactivation du tunnel {tunnel.id}...")
            sdn.delete_flow(f"tun-{tunnel.id}-forward")
            sdn.delete_flow(f"tun-{tunnel.id}-return")

        # Si tout s'est bien passé, on met à jour la base de données
        tunnel.status = new_status
        db.session.commit()
        
        # Log d'audit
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

@api_bp.route('/policies', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau')
def create_policy():
    data = request.get_json()
    if not data or 'nom' not in data:
        return jsonify({'error': 'Le champ nom est requis'}), 400

    try:
        new_policy = SecurityPolicy(nom=data['nom'])
        db.session.add(new_policy)
        db.session.commit()
        
        # Log d'audit
        log_audit(
            action='CREATE_POLICY',
            details=f'Politique de sécurité "{new_policy.nom}" créée',
            resource_type='POLICY',
            resource_id=new_policy.id
        )
        
        return jsonify(new_policy.to_dict()), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur lors de la création: {str(e)}'}), 500

@api_bp.route('/policies', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def get_policies():
    policies = SecurityPolicy.query.all()
    return jsonify([p.to_dict() for p in policies])

@api_bp.route('/policies/<int:policy_id>/rules', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau')
def add_rule_to_policy(policy_id):
    try:
        policy = SecurityPolicy.query.get_or_404(policy_id)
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
        
        # Log d'audit
        log_audit(
            action='ADD_POLICY_RULE',
            details=f'Règle ajoutée à la politique "{policy.nom}": {new_rule.action} {new_rule.protocol}:{new_rule.port}',
            resource_type='POLICY',
            resource_id=policy_id
        )
        
        return jsonify(new_rule.to_dict()), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur lors de l\'ajout de règle: {str(e)}'}), 500

@api_bp.route('/audit-logs', methods=['GET'])
@jwt_required()
@role_required('Auditeur', 'Administrateur Réseau')
def get_audit_logs():
    """Retourne la liste des entrées du journal d'audit."""
    # On récupère les logs en les triant du plus récent au plus ancien
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).all()
    return jsonify([log.to_dict() for log in logs])