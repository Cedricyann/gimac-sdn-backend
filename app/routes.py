# vpn_orchestrator/routes.py

from flask import Blueprint, request, jsonify
from .models import Member, SecurityPolicy, VpnTunnel, User, Role, FlowRule, AuditLog, TunnelFlow
from . import db
from .sdn_controller import OpenDaylightController
from flask_jwt_extended import get_jwt_identity, jwt_required
from .decorators import role_required
from .utils import log_audit
from datetime import datetime, timedelta
import random
import logging
import json
import time
from .pathfinder import find_shortest_path


def extract_port_number(port_value):
    """
    Extrait le numÃ©ro de port depuis une valeur Floodlight.
    
    Exemples:
        "s1-eth1" -> 1
        "2" -> 2
        2 -> 2
        "eth3" -> 3
    
    Args:
        port_value: Valeur du port (string ou int)
        
    Returns:
        int: NumÃ©ro du port
    """
    if isinstance(port_value, int):
        return port_value
    
    if isinstance(port_value, str):
        # Cas 1: Format "sX-ethY" -> extraire Y
        if '-eth' in port_value:
            try:
                return int(port_value.split('-eth')[1])
            except (IndexError, ValueError):
                pass
        
        # Cas 2: Format "ethY" -> extraire Y
        if 'eth' in port_value:
            try:
                return int(port_value.replace('eth', ''))
            except ValueError:
                pass
        
        # Cas 3: C'est dÃ©jÃ  un nombre en string
        try:
            return int(port_value)
        except ValueError:
            pass
    
    # Si rien ne fonctionne, logger et retourner None
    logging.error(f"Impossible d'extraire un numÃ©ro de port depuis: {port_value}")
    return None


def normalize_flow_rule(flow_dict):
    """Normalise les types des champs d'une rÃ¨gle de flux."""
    normalized = flow_dict.copy()
    
    # Champs qui doivent Ãªtre des integers
    int_fields = ['priority', 'in_port', 'nw_proto', 'tp_src', 'tp_dst']
    for field in int_fields:
        if field in normalized and normalized[field] is not None:
            try:
                normalized[field] = int(normalized[field])
            except (ValueError, TypeError):
                logging.warning(f"Impossible de convertir {field}={normalized[field]} en integer")
                del normalized[field]
    
    # Normaliser output dans actions
    if 'actions' in normalized and normalized['actions']:
        if normalized['actions'].startswith('output='):
            try:
                port = int(normalized['actions'].split('=')[1])
                normalized['actions'] = f"output={port}"
            except (ValueError, IndexError):
                pass
    
    return normalized

def normalize_deny_flow(flow_rules, tunnel_id, ingress_dpid_fwd, start_switch_port, src_ip, dst_ip):
    """
    GÃ©nÃ¨re un ensemble de flux pour une politique contenant des rÃ¨gles REFUSER (DENY).
    Retourne la liste complÃ¨te des flux de sÃ©curitÃ©.
    """
    flows_to_add = []
    protocol_map = {'TCP': 6, 'UDP': 17, 'ICMP': 1}
    
    # 1. Traiter chaque rÃ¨gle REFUSER (la prioritÃ© est Ã©levÃ©e pour garantir le blocage)
    for rule in flow_rules:
        action = rule.action.upper()
        if action in ['DENY', 'REFUSER']:
            
            # Uniquement si le protocole est spÃ©cifiÃ© (TCP/UDP/ICMP)
            if rule.protocol in protocol_map:
                protocol_id = protocol_map[rule.protocol]
                
                # --- A. CrÃ©ation du flux DROP (haute prioritÃ©) ---
                flow_drop = {
                    "switch": ingress_dpid_fwd,
                    "name": f"tun{tunnel_id}-fwd-deny-spec-{rule.id}",
                    "priority": 44000, # PrioritÃ© pour le DENY spÃ©cifique
                    "in_port": start_switch_port,
                    "eth_type": 2048, # IPv4 dÃ©cimal (pour compatibilitÃ© Floodlight)
                    "ipv4_src": src_ip,
                    "ipv4_dst": dst_ip,
                    "actions": "" # Action DROP/REFUSER
                }
                
                # Ajout du protocole spÃ©cifique pour que le DROP ne soit pas ALL IP
                if protocol_id != 1: # Si ce n'est pas ICMP (TCP/UDP)
                    flow_drop["nw_proto"] = protocol_id
                    
                # Ajout des ports (si spÃ©cifiÃ©s)
                if rule.source_port and rule.source_port != '*':
                    flow_drop["tp_src"] = int(rule.source_port)
                if rule.dest_port and rule.dest_port != '*':
                    flow_drop["tp_dst"] = int(rule.dest_port)
                
                flows_to_add.append(flow_drop)
                
    # 2. Ajouter la rÃ¨gle FORWARD ALL IP restante (prioritÃ© infÃ©rieure)
    # Ceci garantit que le trafic non matchÃ© par les DENY spÃ©cifiques passe.
    flows_to_add.append({
        "switch": ingress_dpid_fwd,
        "name": f"tun{tunnel_id}-fwd-allow-default",
        "priority": 43000, # PrioritÃ© juste infÃ©rieure Ã  44000
        "in_port": start_switch_port,
        "eth_type": 2048,
        "ipv4_src": src_ip,
        "ipv4_dst": dst_ip,
        "actions": f"output={get_link_port(links, ingress_dpid_fwd, path[1]) if len(path) > 1 else end_switch_port}"
    })
    
    return flows_to_add

def normalize_dpid(dpid_str):
    """Convertit le DPID d'un format OpenDaylight (ex: 'openflow:1') au format 16-hex (ex: '0000000000000001')."""
    if isinstance(dpid_str, str) and dpid_str.startswith('openflow:'):
        try:
            dpid_int = int(dpid_str.split(':')[-1])
            # Retourne le format 16-hex (ex: 0000000000000001)
            return f"{dpid_int:016x}" 
        except ValueError:
            logging.warning(f"Impossible de normaliser le DPID: {dpid_str}")
            return dpid_str
    return dpid_str

def get_link_port(links, src_dpid, dst_dpid):
    """
    Trouve le port de sortie sur src_dpid qui mÃ¨ne Ã  dst_dpid.
    """
    for link in links:
        if link['src-switch'] == src_dpid and link['dst-switch'] == dst_dpid:
            return extract_port_number(link['src-port'])
        if link['src-switch'] == dst_dpid and link['dst-switch'] == src_dpid:
            return extract_port_number(link['dst-port'])
    return None
api_bp = Blueprint('api_bp', __name__, url_prefix='/api')


@api_bp.route('/sdn/test-discovery', methods=['GET'])
@jwt_required()
def test_discovery():
    sdn = OpenDaylightController()
    switches_ok, switches = sdn.get_switches()
    links_ok, links = sdn.get_links()
    return jsonify({
        'switches': {'success': switches_ok, 'count': len(switches)},
        'links': {'success': links_ok, 'count': len(links)},
        'data': {'switches': switches[:3], 'links': links[:3]}
    })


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

        # 2. Commutateurs en ligne (via le contrÃ´leur SDN)
        switches_online_count = 0
        try:
            sdn = OpenDaylightController()
            success, hosts = sdn.get_hosts()
            if success and hosts:
                # Compte le nombre de switchs uniques auxquels les hÃ´tes sont connectÃ©s
                switches_online_count = len(set(h['attachmentPoint'][0]['switchDPID'] for h in hosts if h.get('attachmentPoint')))
        except Exception:
            # En cas d'Ã©chec de connexion au contrÃ´leur, on retourne 0
            switches_online_count = 0

        # 3. Trafic AgrÃ©gÃ© (SIMULÃ‰)
        # NOTE : Le modÃ¨le de donnÃ©es actuel ne suit pas le trafic.
        # Nous simulons cette valeur pour la dÃ©mo.
        aggregate_traffic = 2.4 # Gbps (valeur statique pour l'exemple)

        # 4. Alertes Actives (SIMULÃ‰)
        # NOTE : Il n'y a pas d'entitÃ© "Alerte" dans les modÃ¨les.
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

# --- âœ… NOUVELLES ROUTES POUR LE CONTRÃ”LEUR SDN ---

@api_bp.route('/sdn/topology', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def get_sdn_topology():
    """
    RÃ©cupÃ¨re les donnÃ©es de topologie (commutateurs et liens) du contrÃ´leur SDN.
    """
    # CORRECTION 2 : Utiliser OpenDaylightController
    sdn = OpenDaylightController() 
    switches_success, switches_data = sdn.get_switches()
    links_success, links_data = sdn.get_links()
    hosts_success, hosts_data = sdn.get_hosts()

    if not switches_success:
        return jsonify({'error': 'Impossible de récupérer les commutateurs du contrôleur SDN'}), 500
    
    # Formater les nÅ“uds pour React Flow
    nodes = []
    edges = []
    # La mÃ©thode get_switches() dans ODLController doit renvoyer une liste de dicts avec 'switchDPID'
    for i, s in enumerate(switches_data):
        nodes.append({
            'id': s['switchDPID'],
            'position': {'x': (i % 3) * 200 + random.randint(-20, 20), 'y': (i // 3) * 150 + random.randint(-20, 20)},
            'data': {'label': f"Switch {s['switchDPID'][-4:]}", 'type': 'switch'}
        })

    if hosts_success and hosts_data:
        for i, host in enumerate(hosts_data):
            # Définir raw_dpid au niveau de la boucle pour s'assurer qu'il existe avant la gestion d'erreur.
            raw_dpid = "N/A" # Nouvelle ligne : valeur par défaut pour le débogage

            try:
                ip = host['ipv4'][0] 
                
                # Le DPID est au format ODL (ex: 'openflow:1')
                raw_dpid = host['attachmentPoint'][0]['switch'] 
                
                # NORMALISER le DPID pour qu'il corresponde à l'ID de nœud du switch
                dpid = normalize_dpid(raw_dpid) 
                
                # Chercher le nœud switch pour positionner l'hôte à proximité
                switch_node = next((n for n in nodes if n['id'] == dpid), None)
                
                if switch_node:
                    # Créer le nœud hôte
                    host_node = {
                        'id': ip,
                        'position': {
                            'x': switch_node['position']['x'] + 100, 
                            'y': switch_node['position']['y'] + 50 
                        }, 
                        'data': {'label': f"Hôte\n{ip}", 'type': 'host'}
                    }
                    nodes.append(host_node)
                    
                    # CRÉATION DE L'ARÊTE HÔTE -> SWITCH
                    edges.append({
                        'id': f"edge-{ip}-{dpid}",
                        'source': ip,
                        'target': dpid, # Utilise le DPID normalisé (ex: '000...1')
                        'type': 'host-link'
                    })
                else:
                     logging.warning(f"Impossible de trouver un nœud switch correspondant pour l'hôte {ip} (DPID: {dpid}).")
                
            except (KeyError, IndexError, TypeError) as e:
                # Cette erreur se produit si les clés 'ipv4' ou 'attachmentPoint' manquent dans la réponse ODL
                logging.error(f"Erreur lors du formatage de l'hôte {raw_dpid}: {e}")
                # Ne rien ajouter à nodes/edges si le parsing échoue pour cet hôte
                continue # Passer à l'hôte suivant

    # 3. FORMATTER LES LIENS INTER-SWITCH (EDGES)
    if links_success:
        # ... (Le reste du code des liens inter-switch reste inchangé)
        unique_edge_ids = set()
        for i, link in enumerate(links_data):
            source = link['src-switch']
            target = link['dst-switch']
            edge_id = '-'.join(sorted([source, target]))
            if edge_id not in unique_edge_ids:
                label = f"{link['src-port']}/{link['dst-port']}"
                
                edges.append({
                    'id': f"switch-edge-{i}",
                    'source': source,
                    'target': target,
                    'label': label,
                    'type': 'switch-link'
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
    # CORRECTION 3 : Utiliser OpenDaylightController
    sdn = OpenDaylightController() 
    # La mÃ©thode get_flow_stats est maintenant implÃ©mentÃ©e (mÃªme si simulÃ©e) dans ODLController
    success, data = sdn.get_flow_stats() 

    if not success:
        return jsonify({'error': 'Impossible de récupérer les statistiques de flux'}), 500
    
    # AgrÃ©ger les donnÃ©es: total d'octets par commutateur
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

# --- NOUVELLE FONCTION POUR LE FORMAT ODL ---
def create_odl_flow_payload(
    tunnel_id, dpid, name, priority, in_port, out_port, src_ip, dst_ip, rule=None
):
    """
    Construit le payload de flux au format YANG requis par OpenDaylight.
    
    Args:
        tunnel_id (int): ID du tunnel.
        dpid (str): DPID du switch.
        name (str): Nom du flux.
        priority (int): PrioritÃ© du flux.
        in_port (int): Port d'entrÃ©e.
        out_port (int): Port de sortie (None pour DENY/DROP).
        src_ip (str): IP source.
        dst_ip (str): IP destination.
        rule (FlowRule, optional): RÃ¨gle de sÃ©curitÃ© BDD.
    
    Returns:
        dict: Payload de flux ODL.
    """
    flow_id = f"tun{tunnel_id}-{name.split('-')[-1]}-{abs(priority)}"

    flow_payload = {
        "id": flow_id,
        "flow-name": name,
        "table_id": 0,
        "priority": priority,
        "match": {
            # ODL requiert le format CIDR
            "ipv4-source": f"{src_ip}/32",
            "ipv4-destination": f"{dst_ip}/32",
            "in-port": str(in_port),
            "ethernet-match": {
                "ethernet-type": {
                    "type": 2048 # 0x0800 pour IPv4
                }
            }
        },
        "instructions": {
            "instruction": []
        }
    }
    
    # --- 1. AJOUT DES MATCHES DE RÃˆGLE DE SÃ‰CURITÃ‰ (Couche 4) ---
    if rule and rule.protocol:
        protocol_map = {'TCP': 6, 'UDP': 17, 'ICMP': 1}
        protocol_id = protocol_map.get(rule.protocol.upper())
        
        if protocol_id:
            flow_payload['match']['ip-match'] = {"ip-protocol": protocol_id}

            # Ports uniquement pour TCP et UDP
            if protocol_id == 6 or protocol_id == 17:
                port_match = {}
                if rule.source_port and rule.source_port != '*':
                    port_match[f"{rule.protocol.lower()}-source-port"] = int(rule.source_port)
                if rule.dest_port and rule.dest_port != '*':
                    port_match[f"{rule.protocol.lower()}-destination-port"] = int(rule.dest_port)

                if port_match:
                    flow_payload['match'][f"{rule.protocol.lower()}-match"] = port_match

    # --- 2. AJOUT DES ACTIONS (ALLOW vs DENY) ---
    if out_port is not None:
        # ALLOW: Action de sortie vers le port spÃ©cifiÃ©
        flow_payload['instructions']['instruction'].append({
            "order": 0,
            "apply-actions": {
                "action": [
                    {
                        "order": 0,
                        "output-action": {
                            # ODL requiert le port en tant que chaÃ®ne
                            "output-node-connector": str(out_port) 
                        }
                    }
                ]
            }
        })
    # else: DENY/DROP est implicite lorsque le bloc 'apply-actions' est omis ou vide.

    # Ajout du flow_id pour la gestion (push_flow et delete_flow)
    flow_obj_for_flask = {
     'switch': dpid,
     'flow_id': flow_id,
     'flow_name': name,
     'odl_payload': {
        
        "flow": [flow_payload] 
      }
    }

    return flow_obj_for_flask


@api_bp.route('/tunnels', methods=['POST'])
@jwt_required()
@role_required('Administrateur Réseau', 'Opérateur Réseau')
def create_tunnel():
    """
    Crée un tunnel VPN avec politique de sécurité entre deux membres.
    Implémente les règles de flux OpenDaylight avec priorités correctes.
    """
    
    # ===== CONSTANTES DE PRIORITÉ =====
    SECURITY_PRIORITY_DROP = 46000      # Règles DENY spécifiques (haute priorité)
    SECURITY_PRIORITY_ALLOW = 45000     # Règles ALLOW spécifiques
    SECURITY_PRIORITY_CATCHALL = 44000  # Règle par défaut (catch-all)
    ROUTING_PRIORITY = 1000             # Flux de routage intermédiaire (basse priorité)
    
    logging.info(">>> Début de create_tunnel <<<")
    # ===== VALIDATION DES DONNÉES D'ENTRÉE =====
    data = request.get_json()
    tunnel_type = data.get('tunnel_type', 'FLOW_BASED')
    required_fields = ['nom', 'ipSource', 'ipDest', 'policy_id']
    if tunnel_type == 'VXLAN' and 'vni' not in data:
        return jsonify({'error': 'Le champ `vni` est requis pour un tunnel VXLAN'}), 400
    if not all(k in data for k in required_fields):
        return jsonify({'error': f'Les champs {", ".join(required_fields)} sont requis'}), 400

    src_ip = data['ipSource']
    dst_ip = data['ipDest']
    policy_id = data.get('policy_id')
    
    # Vérifier que la politique existe
    policy = SecurityPolicy.query.get(policy_id)
    if not policy:
        return jsonify({'error': f'Politique de sécurité avec ID {policy_id} non trouvée'}), 404

    # ===== ÉTAPE 1: DÉCOUVERTE DE LA TOPOLOGIE =====
    sdn = OpenDaylightController()
    hosts_ok, hosts = sdn.get_hosts()
    logging.info(f"get_hosts terminé. Succès: {hosts_ok}. Nombre d'hôtes: {len(hosts) if hosts else 0}")
    links_ok, links = sdn.get_links()
    switches_ok, switches = sdn.get_switches()
    
    # Validation de la découverte
    if not hosts_ok or not links_ok:
        return jsonify({'error': 'Impossible de récupérer les informations du contrôleur SDN ODL'}), 500

    if not switches_ok or len(switches) < 2:
        return jsonify({
            'error': 'Le contrôleur SDN ne détecte pas assez de switches.',
            'details': {
                'switches_count': len(switches) if switches_ok else 0,
                'links_count': len(links) if links_ok else 0
            }
        }), 503

    # Trouver les hôtes source et destination
    logging.info(f"Recherche de l'hôte source avec IP: {src_ip}")
    src_host = next((h for h in hosts if src_ip in h.get('ipv4', [])), None)
    logging.info(f"Recherche de l'hôte destination avec IP: {dst_ip}")
    dst_host = next((h for h in hosts if dst_ip in h.get('ipv4', [])), None)
    
    if not src_host or not dst_host:
        return jsonify({'error': 'Hôte source ou destination non découvert par le contrôleur'}), 404

    # Extraire les informations de connexion
    try:
        
        logging.info("Début de l'extraction des points d'attachement...")
        start_switch_dpid_raw = src_host.get('attachmentPoint', [{}])[0].get('switch')
        start_switch_port_raw = src_host.get('attachmentPoint', [{}])[0].get('port')
        end_switch_dpid_raw = dst_host.get('attachmentPoint', [{}])[0].get('switch')
        end_switch_port_raw = dst_host.get('attachmentPoint', [{}])[0].get('port')

        # ===> LOG IMMÉDIAT DES VALEURS BRUTES <===
        logging.info(f"===> DPID BRUT SOURCE: '{start_switch_dpid_raw}' (Type: {type(start_switch_dpid_raw)})")
        logging.info(f"===> DPID BRUT DEST: '{end_switch_dpid_raw}' (Type: {type(end_switch_dpid_raw)})")
        logging.info(f"===> PORT BRUT SOURCE: '{start_switch_port_raw}'")
        logging.info(f"===> PORT BRUT DEST: '{end_switch_port_raw}'")

        if not all([start_switch_dpid_raw, start_switch_port_raw, end_switch_dpid_raw, end_switch_port_raw]):
            logging.error("Données d'attachement manquantes dans la réponse ODL.")
            logging.error(f"src_host AP: {src_host.get('attachmentPoint')}")
            logging.error(f"dst_host AP: {dst_host.get('attachmentPoint')}")
            raise ValueError("Données d'attachement manquantes.")
       

        # ===> NORMALISATION <===
        start_switch_dpid = normalize_dpid(start_switch_dpid_raw)
        end_switch_dpid = normalize_dpid(end_switch_dpid_raw)
        start_switch_port = extract_port_number(start_switch_port_raw)
        end_switch_port = extract_port_number(end_switch_port_raw)

        # ===> LOG APRÈS NORMALISATION <===
        logging.info(f"===> DPID NORMALISÉ SOURCE: '{start_switch_dpid}'")
        logging.info(f"===> DPID NORMALISÉ DEST: '{end_switch_dpid}'")
        logging.info(f"===> PORT NORMALISÉ SOURCE: {start_switch_port}")
        logging.info(f"===> PORT NORMALISÉ DEST: {end_switch_port}")
        

        # Vérifier si la normalisation a échoué
        if start_switch_dpid is None or end_switch_dpid is None:
           raise ValueError(f"Échec de normalisation des DPIDs bruts: '{start_switch_dpid_raw}', '{end_switch_dpid_raw}'")
        if start_switch_port is None or end_switch_port is None:
           raise ValueError(f"Échec d'extraction des numéros de port bruts: '{start_switch_port_raw}', '{end_switch_port_raw}'")

    except (KeyError, IndexError, ValueError, AttributeError) as e: # Attraper aussi AttributeError
         logging.exception(f"Erreur lors de l'extraction/validation des points d'attachement: {e}")
         logging.error(f"Données hôte source: {src_host}")
         logging.error(f"Données hôte destination: {dst_host}")
         return jsonify({'error': f'Infos ODL incomplètes ou inattendues ({type(e).__name__}): {e}'}), 500
    except Exception as e:
       logging.exception(f"Erreur inattendue lors de l'extraction: {e}")
       return jsonify({'error': f'Erreur inattendue: {e}'}), 500

    # ===== ÉTAPE 2: GÉNÉRATION DES FLUX SELON LE TYPE =====
    tunnel_id = random.randint(1000, 9999)
    flows_to_push = []
    vxlan_interfaces_created = [] # Pour le rollback
  


    # 🛤️ AIGUILLAGE DE LA LOGIQUE
    if tunnel_type == 'VXLAN':
        logging.info(f"Début de la création du tunnel VXLAN {tunnel_id}")
        vni = data['vni']
        
        # --- 2A. CRÉATION DES INTERFACES VXLAN ---
        src_mgmt_ip = sdn.dpid_to_mgmt_ip.get(start_switch_dpid)
        dst_mgmt_ip = sdn.dpid_to_mgmt_ip.get(end_switch_dpid)
        if not src_mgmt_ip or not dst_mgmt_ip:
            return jsonify({'error': 'IPs de management des switches introuvables'}), 500

        try:
           src_suffix = f"s{int(start_switch_dpid, 16)}"
           dst_suffix = f"s{int(end_switch_dpid, 16)}"
        except ValueError:
             logging.error(f"Impossible de dériver le suffixe depuis les DPIDs: {start_switch_dpid}, {end_switch_dpid}")
             return jsonify({'error': 'Format DPID invalide pour générer noms VXLAN uniques'}), 500

        vxlan_src_name = f"vxlan{vni}-{tunnel_id}-{src_suffix}"
        vxlan_dst_name = f"vxlan{vni}-{tunnel_id}-{dst_suffix}"
        logging.info(f"Noms d'interface uniques générés: '{vxlan_src_name}', '{vxlan_dst_name}'")
        # ===> FIN MODIFICATION 1 <===

        success_src, resp_src = sdn.create_vxlan_interface(start_switch_dpid, vxlan_src_name, dst_mgmt_ip, vni)
        if not success_src: return jsonify({'error': f'Échec VXLAN source: {resp_src}'}), 500
        vxlan_src_ofport = resp_src.get('ofport')
        vxlan_interfaces_created.append({'dpid': start_switch_dpid, 'name': vxlan_src_name})

        logging.info("⏳ Pause de 3s avant création sur le switch destination...")
        time.sleep(3)
        
        success_dst, resp_dst = sdn.create_vxlan_interface(end_switch_dpid, vxlan_dst_name, src_mgmt_ip, vni)
        if not success_dst:
            sdn.delete_vxlan_interface(start_switch_dpid, vxlan_src_name) # Rollback
            return jsonify({'error': f'Échec VXLAN destination: {resp_dst}'}), 500
        vxlan_dst_ofport = resp_dst.get('ofport')
        vxlan_interfaces_created.append({'dpid': end_switch_dpid, 'name': vxlan_dst_name})

        # --- 2B. GÉNÉRATION DES FLUX VXLAN ---
        # Priorités
       
        VXLAN_EXIT_PRIORITY = 30000

        # FLUX ALLER:
        # Appliquer la sécurité sur le switch source, si autorisé, envoyer vers le port VXLAN
        for rule in policy.rules:
            out_port = vxlan_src_ofport if rule.action.upper() in ['ALLOW', 'AUTORISER'] else None
            priority = SECURITY_PRIORITY_ALLOW if out_port else SECURITY_PRIORITY_DROP
            flows_to_push.append(create_odl_flow_payload(tunnel_id, start_switch_dpid, f"vxlan-fwd-sec-{rule.id}", priority, start_switch_port, out_port, src_ip, dst_ip, rule))
        flows_to_push.append(create_odl_flow_payload(tunnel_id, start_switch_dpid, "vxlan-fwd-catchall", SECURITY_PRIORITY_CATCHALL, start_switch_port, None, src_ip, dst_ip))
        
        # Sur le switch de destination, le trafic sortant du tunnel est envoyé à l'hôte
        flows_to_push.append(create_odl_flow_payload(tunnel_id, end_switch_dpid, "vxlan-fwd-exit", VXLAN_EXIT_PRIORITY, vxlan_dst_ofport, end_switch_port, src_ip, dst_ip))

        # FLUX RETOUR (symétrique):
        for rule in policy.rules:
            out_port = vxlan_dst_ofport if rule.action.upper() in ['ALLOW', 'AUTORISER'] else None
            priority = SECURITY_PRIORITY_ALLOW if out_port else SECURITY_PRIORITY_DROP
            flows_to_push.append(create_odl_flow_payload(tunnel_id, end_switch_dpid, f"vxlan-ret-sec-{rule.id}", priority, end_switch_port, out_port, dst_ip, src_ip, rule))
        flows_to_push.append(create_odl_flow_payload(tunnel_id, end_switch_dpid, "vxlan-ret-catchall", SECURITY_PRIORITY_CATCHALL, end_switch_port, None, dst_ip, src_ip))
        
        flows_to_push.append(create_odl_flow_payload(tunnel_id, start_switch_dpid, "vxlan-ret-exit", VXLAN_EXIT_PRIORITY, vxlan_src_ofport, start_switch_port, dst_ip, src_ip))

    else:
        # type == 'FLOW_BASED'
        # ===== LOGIQUE DE CRÉATION DU TUNNEL FLOW-BASED =====
     logging.info(f"Début de la création du tunnel Flow-Based {tunnel_id}")
        # ===== ÉTAPE 2: CALCUL DU CHEMIN =====
     path = find_shortest_path(links, start_switch_dpid, end_switch_dpid)
     if not path:
          return jsonify({'error': 'Aucun chemin trouvé entre les switches'}), 404
      
     logging.info(f"Chemin calculé pour le tunnel '{data['nom']}': {' -> '.join([p[-4:] for p in path])}")

        # ===== ÉTAPE 3: GÉNÉRATION DES RÈGLES DE FLUX =====
     tunnel_id = random.randint(100, 999)
     flows_to_push = []
    
     # ===== 3A. FLUX ALLER (src -> dst) =====
     ingress_dpid_fwd = path[0]
     output_port_fwd = end_switch_port if len(path) == 1 else get_link_port(links, ingress_dpid_fwd, path[1])
    
     if not output_port_fwd:
        return jsonify({'error': f"Port de connexion introuvable entre {ingress_dpid_fwd[-4:]} et {path[1][-4:]}"}), 500

     # --- Règles de sécurité spécifiques (ALLOW/DENY) ---
     for rule in policy.rules:
         action = rule.action.upper()
         is_allow = action in ['ALLOW', 'AUTORISER']
        
         priority = SECURITY_PRIORITY_ALLOW if is_allow else SECURITY_PRIORITY_DROP
         out_port = output_port_fwd if is_allow else None  # None = DROP
        
         flow_obj = create_odl_flow_payload(
             tunnel_id=tunnel_id,
             dpid=ingress_dpid_fwd,
             name=f"tun{tunnel_id}-fwd-{action.lower()}-{rule.id}",
             priority=priority,
             in_port=start_switch_port,
             out_port=out_port,
             src_ip=src_ip,
             dst_ip=dst_ip,
             rule=rule
         )
         flows_to_push.append(flow_obj)
    
     # --- Règle catch-all (par défaut = DROP) ---
     flows_to_push.append(create_odl_flow_payload(
         tunnel_id=tunnel_id,
         dpid=ingress_dpid_fwd,
         name=f"tun{tunnel_id}-fwd-security-catchall",
         priority=SECURITY_PRIORITY_CATCHALL,
         in_port=start_switch_port,
         out_port=None,  # DROP par défaut
         src_ip=src_ip,
         dst_ip=dst_ip
     ))
    
     # --- Règles de routage pour switches intermédiaires/sortie ---
     if len(path) > 1:
         for i, current_dpid in enumerate(path[1:], start=1):
             input_port = get_link_port(links, current_dpid, path[i-1])
             if not input_port:
                 return jsonify({'error': f"Port d'entrée introuvable sur {current_dpid[-4:]}"}), 500
            
             # Dernier switch : sortie vers l'hôte
             if i == len(path) - 1:
                 flow_name = f"tun{tunnel_id}-fwd-out"
                 output_port = end_switch_port
             # Switches intermédiaires
             else:
                 output_port = get_link_port(links, current_dpid, path[i+1])
                 if not output_port:
                     return jsonify({'error': f"Port de sortie introuvable sur {current_dpid[-4:]}"}), 500
                 flow_name = f"tun{tunnel_id}-fwd-mid-{i}"
            
             flows_to_push.append(create_odl_flow_payload(
                 tunnel_id=tunnel_id,
                 dpid=current_dpid,
                 name=flow_name,
                 priority=ROUTING_PRIORITY,
                 in_port=input_port,
                 out_port=output_port,
                 src_ip=src_ip,
                 dst_ip=dst_ip
             ))
    
     # ===== 3B. FLUX RETOUR (dst -> src) =====
     return_path = list(reversed(path))
     ingress_dpid_ret = return_path[0]
     output_port_ret = start_switch_port if len(return_path) == 1 else get_link_port(links, ingress_dpid_ret, return_path[1])
    
     if not output_port_ret:
         return jsonify({'error': f"Port de connexion retour introuvable"}), 500

     # --- Règles de sécurité spécifiques RETOUR ---
     for rule in policy.rules:
         action = rule.action.upper()
         is_allow = action in ['ALLOW', 'AUTORISER']
        
         priority = SECURITY_PRIORITY_ALLOW if is_allow else SECURITY_PRIORITY_DROP
         out_port = output_port_ret if is_allow else None
        
         flow_obj = create_odl_flow_payload(
             tunnel_id=tunnel_id,
             dpid=ingress_dpid_ret,
             name=f"tun{tunnel_id}-ret-{action.lower()}-{rule.id}",
             priority=priority,
             in_port=end_switch_port,
             out_port=out_port,
             src_ip=dst_ip,  # IPs inversées
             dst_ip=src_ip,
             rule=rule
         )
         flows_to_push.append(flow_obj)
    
     # --- Règle catch-all retour ---
     flows_to_push.append(create_odl_flow_payload(
         tunnel_id=tunnel_id,
         dpid=ingress_dpid_ret,
         name=f"tun{tunnel_id}-ret-deny-default",
         priority=SECURITY_PRIORITY_CATCHALL,
         in_port=end_switch_port,
         out_port=None,
         src_ip=dst_ip,
         dst_ip=src_ip
     ))
    
     # --- Règles de routage retour ---
     if len(return_path) > 1:
         for i, current_dpid in enumerate(return_path[1:], start=1):
             input_port = get_link_port(links, current_dpid, return_path[i-1])
             if not input_port:
                 return jsonify({'error': f"Port d'entrée retour introuvable"}), 500
            
             if i == len(return_path) - 1:
                 flow_name = f"tun{tunnel_id}-ret-out"
                 output_port = start_switch_port
             else:
                 output_port = get_link_port(links, current_dpid, return_path[i+1])
                 if not output_port:
                     return jsonify({'error': f"Port de sortie retour introuvable"}), 500
                 flow_name = f"tun{tunnel_id}-ret-mid-{i}"
            
             flows_to_push.append(create_odl_flow_payload(
                 tunnel_id=tunnel_id,
                 dpid=current_dpid,
                 name=flow_name,
                 priority=ROUTING_PRIORITY,
                 in_port=input_port,
                 out_port=output_port,
                 src_ip=dst_ip,
                 dst_ip=src_ip
             ))

    # ===== ÉTAPE 4: SAUVEGARDE EN BASE DE DONNÉES =====
    src_member = Member.query.filter_by(ip_simulee=src_ip).first()
    dst_member = Member.query.filter_by(ip_simulee=dst_ip).first()
    
    if not src_member or not dst_member:
        return jsonify({'error': 'Membres non trouvés dans la BDD pour les IPs fournies'}), 404

    new_tunnel = VpnTunnel(
        nom=data['nom'],
        description=data.get('description'),
        tunnel_type=data['tunnel_type'],
        vni=data.get('vni'),
        src_member_id=src_member.id,
        dst_member_id=dst_member.id,
        policy_id=policy_id,
        status='PENDING'
    )
    
    # 🔧 CORRECTION: Utiliser 'flow_name' au lieu de 'flow-name'
    for flow_obj in flows_to_push:
        tunnel_flow = TunnelFlow(
            flow_name=flow_obj['flow_name'],  # ✅ CORRIGÉ
            switch_dpid=flow_obj['switch'],
            flow_details=flow_obj
        )
        new_tunnel.tunnel_flows.append(tunnel_flow)

    if tunnel_type == 'VXLAN':
        # Stocker les informations complètes pour faciliter la suppression
        vxlan_interfaces_created_info = [
           {'dpid': start_switch_dpid, 'name': vxlan_src_name, 'ofport': vxlan_src_ofport},
           {'dpid': end_switch_dpid, 'name': vxlan_dst_name, 'ofport': vxlan_dst_ofport}
        ]
        new_tunnel.tunnel_flows.append(TunnelFlow(
            flow_name=f"vxlan-metadata-{tunnel_id}", switch_dpid='metadata',
            flow_details={'type': 'vxlan_metadata',
                      'interfaces': vxlan_interfaces_created_info # Contient les noms/ofports uniques
                         }
    ))
    try:
        db.session.add(new_tunnel)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        # Si la BDD échoue, on nettoie les interfaces VXLAN si elles ont été créées
        for iface in vxlan_interfaces_created: sdn.delete_vxlan_interface(iface['dpid'], iface['name'])
        return

    # ===== ÉTAPE 5: INSTALLATION DES FLUX SUR ODL =====
    logging.info(f"Installation de {len(flows_to_push)} flux pour le tunnel {tunnel_id}")
    
    pushed_flows = []
    success_overall = True
    

    for flow_obj in flows_to_push:
        success, _ = sdn.push_flow(flow_obj)
        if success:
            pushed_flows.append(flow_obj)
        else:
            success_overall = False
            break

    # ===== FINALISATION =====
    if success_overall:
        new_tunnel.status = 'ACTIVE'
        db.session.commit()
        log_audit('CREATE_TUNNEL', f'Tunnel "{new_tunnel.nom}" ({tunnel_type}) créé.', 'TUNNEL', new_tunnel.id)
        return jsonify(new_tunnel.to_dict()), 201
    else:
        # ROLLBACK COMPLET
        logging.warning("Échec de l'installation des flux, début du rollback complet...")
        for flow in pushed_flows: sdn.delete_flow(flow)
        for iface in vxlan_interfaces_created: sdn.delete_vxlan_interface(iface['dpid'], iface['name'])
        
        db.session.delete(new_tunnel)
        db.session.commit()
        
        return jsonify({'error': "Échec de l'installation d'un flux sur ODL. Rollback effectué."}), 500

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
        
        sdn = OpenDaylightController()
        
        # --- MODIFICATION MAJEURE : Logique de suppression VXLAN ---
        
        flows_to_delete_bdd = tunnel.tunnel_flows
        vxlan_interfaces_to_delete = [] # Stocker les interfaces à supprimer
        flows_to_delete_sdn = [] # Stocker les flux réguliers
        
        if flows_to_delete_bdd:
            logging.info(f"Analyse de {len(flows_to_delete_bdd)} objets pour suppression (tunnel {tunnel_id})")
            
            # --- Étape 1: Trier les objets à supprimer ---
            for flow_obj_bdd in flows_to_delete_bdd:
                flow_details = flow_obj_bdd.flow_details
                if flow_details.get('type') == 'vxlan_metadata':
                    vxlan_interfaces_to_delete.extend(flow_details.get('interfaces', []))
                else:
                    flows_to_delete_sdn.append(flow_details)
            
            # --- Étape 2: Supprimer les flux de trafic d'abord ---
            logging.info(f"Suppression de {len(flows_to_delete_sdn)} flux de trafic...")
            for flow_data_to_send in flows_to_delete_sdn:
                # S'assurer que l'objet est bien un flux
                if 'flow_name' not in flow_data_to_send:
                    logging.warning(f"Objet ignoré (pas un flux): {flow_data_to_send.get('type')}")
                    continue
                    
                success, response = sdn.delete_flow(flow_data_to_send) 
                
                if not success:
                    # Grâce à la Modif 1, 'response' contiendra l'erreur 404
                    if "data-missing" in str(response) or "404" in str(response) or "not found" in str(response).lower():
                        logging.warning(f"Flux ODL {flow_data_to_send['flow_name']} n'existe plus sur ODL. Suppression BDD continue.")
                        continue # C'est OK, le flux est déjà parti
                    else:
                        # C'est une vraie erreur (ex: ODL déconnecté)
                        logging.error(f"ÉCHEC CRITIQUE de suppression du flux ODL {flow_data_to_send['flow_name']} : {response}")
                        db.session.rollback()
                        return jsonify({'error': f"Échec de la suppression du flux {flow_data_to_send['flow_name']} sur ODL."}), 500

            # --- Étape 3: Supprimer les interfaces VXLAN (après arrêt du trafic) ---
            logging.info(f"Suppression de {len(vxlan_interfaces_to_delete)} interfaces VXLAN...")
            for iface in vxlan_interfaces_to_delete:
                if 'dpid' in iface and 'name' in iface:
                    logging.info(f"Suppression de l'interface VXLAN {iface['name']} sur {iface['dpid']}")
                    success, response = sdn.delete_vxlan_interface(iface['dpid'], iface['name'])
                    
                    if not success:
                        # Gérer les 404 de la même manière
                        if "data-missing" in str(response) or "404" in str(response) or "not found" in str(response).lower():
                            logging.warning(f"Interface ODL {iface['name']} n'existe plus sur ODL. Suppression BDD continue.")
                            continue # C'est OK
                        else:
                            logging.error(f"ÉCHEC CRITIQUE de suppression de l'interface VXLAN {iface['name']} : {response}")
                            db.session.rollback()
                            return jsonify({'error': f"Échec de la suppression de l'interface {iface['name']} sur ODL."}), 500
                else:
                    logging.warning(f"Métadonnée VXLAN malformée, suppression d'interface ignorée: {iface}")

        # --- Fin de la suppression SDN ---
        # Si tout s'est bien passé, supprimer l'objet tunnel de la BDD
        # (La cascade supprimera les TunnelFlow associés)
        db.session.delete(tunnel)
        db.session.commit()
       
        # --- FIN DE LA MODIFICATION ---
        
        log_audit(
            action='DELETE_TUNNEL',
            details=f'Tunnel "{tunnel_name}" (ID: {tunnel_id}) supprimé',
            resource_type='TUNNEL',
            resource_id=tunnel_id
        )
        return jsonify({'success': f'Tunnel "{tunnel_name}" supprimé avec succès'}), 200
    
    except Exception as e:
        # Ceci gère toutes les erreurs qui ne sont pas des échecs ODL (ex: erreur BDD, 404)
        db.session.rollback()
        logging.error(f"Erreur inattendue lors de la suppression du tunnel {tunnel_id}: {str(e)}")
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
            return jsonify({'error': 'Membres associÃ©s au tunnel introuvables'}), 404

        src_ip = src_member.ip_simulee
        dst_ip = dst_member.ip_simulee
        if not src_ip or not dst_ip:
             return jsonify({'error': 'Les membres associés au tunnel doivent avoir des IPs simulées'}), 400

        sdn = OpenDaylightController()
        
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
                src_switch = src_host['attachmentPoint'][0]['switch']
                dst_switch = dst_host['attachmentPoint'][0]['switch']
            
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
                return jsonify({'error': 'échec de la réactivation du tunnel sur le réseau SDN'}), 500

        elif new_status == 'INACTIVE':
           # Utiliser les flux enregistrés en BDD pour garantir la correspondance exacte
            flows_to_delete = tunnel.tunnel_flows
            
            for flow_obj_bdd in flows_to_delete:
                flow_data_to_send = flow_obj_bdd.flow_details
                
                # Supprimer le flux du contrôleur SDN
                success, response = sdn.delete_flow(flow_data_to_send)
                
                # Si la suppression d'un flux échoue, nous devons l'enregistrer mais continuer le nettoyage
                if not success:
                    logging.error(f"ÉCHEC de suppression ODL lors de la DÉSACTIVATION du flux {flow_data_to_send['flow_name']}. Réponse: {response}")
                    #
        tunnel.status = new_status
        db.session.commit()
        
        log_audit(
            action='UPDATE_TUNNEL_STATUS',
            details=f'Statut du tunnel "{tunnel.nom}" changé de {old_status} à  {new_status}',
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
        log_audit('UPDATE_POLICY', f'Politique de sécurité "{policy.nom}" mise à  jour', 'POLICY', policy.id)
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
    """RÃ©cupÃ¨re la liste paginÃ©e de tous les utilisateurs."""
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
    """CrÃ©e un nouvel utilisateur (logique dÃ©placÃ©e depuis /auth/register)."""
    data = request.get_json()
    if not data or not all(k in data for k in ['username', 'password', 'role_name']):
        return jsonify({'error': 'Les champs username, password et role_name sont requis'}), 400

    if User.query.filter_by(username=data['username']).first():
        return jsonify({'error': 'Ce nom d\'utilisateur existe déjà '}), 400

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
    """Met à  jour le rôle et/ou le mot de passe d'un utilisateur."""
    user = User.query.get_or_404(user_id)
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'Données manquantes'}), 400
    
    # Mise Ã  jour du rÃ´le
    if 'role_name' in data and data['role_name'] != (user.role.name if user.role else None):
        role = Role.query.filter_by(name=data['role_name']).first()
        if not role:
            return jsonify({'error': f"Le rôle '{data['role_name']}' est invalide"}), 404
        user.role = role
        log_audit('UPDATE_USER_ROLE', f'Le rôle de "{user.username}" a été changé en "{role.name}"', 'USER', user.id)

    # Mise Ã  jour du mot de passe (si fourni et non vide)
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


# --- ROUTE POUR LES RÃ”LES ---

@api_bp.route('/roles/', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau', 'Operateur Réseau')
def get_roles():
    """RÃ©cupÃ¨re la liste de tous les rÃ´les disponibles."""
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

@api_bp.route('/sdn/diagnostic', methods=['GET'])
@jwt_required()
@role_required('Administrateur Réseau') # Rôle Corrigé
def sdn_diagnostic():
    """
    Endpoint de diagnostic pour tester la connexion et l'état de dÃ©couverte du contrÃ´leur ODL.
    """
    sdn = OpenDaylightController()
    diagnostics = {
        'controller_url': sdn.controller_url,
        'connection_ok': False,
        'switches': {'ok': False, 'count': 0, 'error': None},
        'topology': {'ok': False, 'links_count': 0, 'error': None},
        'hosts': {'ok': False, 'count': 0, 'error': None},
    }

    # Test 1: Switches
    try:
        sw_ok, sw_data = sdn.get_switches()
        diagnostics['switches']['ok'] = sw_ok
        diagnostics['switches']['count'] = len(sw_data) if sw_ok and isinstance(sw_data, list) else 0
        diagnostics['connection_ok'] = sw_ok
        if not sw_ok:
            diagnostics['switches']['error'] = str(sw_data)[:100]
    except Exception as e:
        diagnostics['switches']['error'] = str(e)
        
    # Test 2: Topologie (liens)
    try:
        topo_ok, topo_data = sdn.get_links()
        diagnostics['topology']['ok'] = topo_ok
        diagnostics['topology']['links_count'] = len(topo_data) if topo_ok and isinstance(topo_data, list) else 0
        if not topo_ok:
            diagnostics['topology']['error'] = str(topo_data)[:100]
    except Exception as e:
        diagnostics['topology']['error'] = str(e)
        
    # Test 3: Hosts
    try:
        h_ok, h_data = sdn.get_hosts()
        diagnostics['hosts']['ok'] = h_ok
        diagnostics['hosts']['count'] = len(h_data) if h_ok and isinstance(h_data, list) else 0
        if not h_ok:
            diagnostics['hosts']['error'] = str(h_data)[:100]
    except Exception as e:
        diagnostics['hosts']['error'] = str(e)

    status_code = 200 if diagnostics['connection_ok'] else 503
    return jsonify(diagnostics), status_code