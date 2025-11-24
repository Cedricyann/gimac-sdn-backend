# vpn_orchestrator/sdn_controller.py
import requests
import os
import json
import logging
import random
from urllib.parse import quote
import time
from typing import List, Dict, Any, Tuple

# Configuration de base d'OpenDaylight
ODL_USER = "admin"
ODL_PASS = "admin"

# Endpoints ODL standard (OpenFlowPlugin)
FLOW_CONFIG_ENDPOINT = "/restconf/config/opendaylight-inventory:nodes/node/{dpid}/table/0/flow/{flow_id}"
NODES_ENDPOINT = "/restconf/operational/opendaylight-inventory:nodes"
TOPOLOGY_ENDPOINT = "/restconf/operational/network-topology:network-topology/topology/flow 1"
FLOW_STATS_ENDPOINT = "/restconf/operational/opendaylight-inventory:nodes" # Nous utilisons cet endpoint pour parcourir les stats

class OpenDaylightController:
    """
    Classe pour interagir avec un contrÃ´leur SDN OpenDaylight (ODL).
    Maintient une interface compatible avec les besoins de routes.py.
    """
    def __init__(self):
        """Initialise le contrÃ´leur en dÃ©finissant les endpoints de l'API."""
        # RÃ©cupÃ©rer l'URL Ã  partir des variables d'environnement
        self.controller_url = os.environ.get("ODL_URL", "http://127.0.0.1:8181")
        self.auth = (ODL_USER, ODL_PASS)
        self.headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        }
        self.dpid_to_mgmt_ip = self._discover_switch_management_ips()
        logging.info(f"Mapping DPID->IP initialisé: {self.dpid_to_mgmt_ip}") # Log pour vérifier

    def _discover_switch_management_ips(self) -> Dict[str, str]:
      """
      Découvre dynamiquement les IPs de management des switches OVSDB.
      Compatible avec le format JSON d'OpenDaylight.
      """
      logging.info("Début de la découverte dynamique des IPs de management...")
      mapping = {}
      """
      try:
          # Récupérer la topologie OVSDB
          success, data = self._make_request(
              "GET", 
              "/restconf/operational/network-topology:network-topology/topology/ovsdb:1"
          )
        
          if not success:
              raise ConnectionError("Impossible de récupérer la topologie OVSDB.")

          nodes = data.get('topology', [{}])[0].get('node', [])
          if not nodes:
              raise ValueError("Topologie OVSDB vide.")

          # Étape 1 : Trouver le nœud de connexion OVSDB et son IP
          connection_ip = None
          connection_node_id = None
        
          for node in nodes:
              node_id = node.get('node-id', '')
            
              # Le nœud de connexion a "ovsdb:connection-info"
              if 'ovsdb:connection-info' in node:
                  conn_info = node['ovsdb:connection-info']
                  connection_ip = conn_info.get('local-ip')
                  connection_node_id = node_id
                  logging.info(f"✓ Nœud de connexion OVSDB trouvé : {connection_node_id}")
                  logging.info(f"  IP de management : {connection_ip}")
                  break

          if not connection_ip:
              raise ValueError("Aucune connection-info trouvée dans la topologie OVSDB.")

          # Étape 2 : Parcourir les bridges et extraire leurs DPID
          for node in nodes:
              node_id = node.get('node-id', '')
            
              # Identifier les nœuds bridge (contiennent "/bridge/")
              if '/bridge/' in node_id:
                  bridge_name = node.get('ovsdb:bridge-name')
                  dpid_raw = node.get('ovsdb:datapath-id')
                
                  if not dpid_raw:
                      logging.warning(f"Bridge {bridge_name} sans datapath-id, ignoré.")
                      continue
                
                  # Normaliser le DPID (00:00:00:00:00:00:00:01 → 0000000000000001)
                  dpid_normalized = dpid_raw.replace(':', '').lower()
                
                  # Vérifier que ce bridge est géré par le nœud de connexion trouvé
                  managed_by = node.get('ovsdb:managed-by', '')
                  if connection_node_id in managed_by:
                      mapping[dpid_normalized] = connection_ip
                      logging.info(f"✓ Mapping : {bridge_name} ({dpid_normalized}) → {connection_ip}")
                  else:
                      logging.warning(f"Bridge {bridge_name} non géré par {connection_node_id}")

          if not mapping:
              raise ValueError("Aucun bridge trouvé dans la topologie.")

      except Exception as e:
          logging.error(f"Erreur lors de la découverte : {e}")
          mapping = {}
      """
      # Fallback statique (au cas où)
      if not mapping:
          logging.warning("⚠️ Découverte OVSDB échouée. Utilisation du mapping 'statique-automatique'.")
          
          # 1. Appeler ODL pour lister les switches connectés
          success, data = self._make_request("GET", NODES_ENDPOINT)
          
          if success:
              nodes = data.get('nodes', {}).get('node', [])
              discovered_dpids = []
              
              for node in nodes:
                  # 2. Extraire et normaliser les DPIDs réels
                  dpid, _ = self._extract_dpid_port_odl(node['id']) #
                  if dpid:
                      discovered_dpids.append(dpid)
              
              # 3. Trier les DPIDs pour un mapping stable
              discovered_dpids.sort()
              
              if not discovered_dpids:
                  logging.error("Fallback a échoué: Aucun switch découvert via NODES_ENDPOINT. Maintien du mapping hardcodé.")
                  # Revenir au mapping hardcodé en DERNIER RECOURS
                  mapping = {
                      '0000000000000001': '172.18.0.11',  # OVS-A (Site GIMAC)
                      '0000000000000002': '10.0.0.11',    # OVS-B (Site Banque X - accessible via VPN)
    
                  }
              else:
                  # --- DÉBUT DE LA MODIFICATION LOGIQUE ---
                  
                  # 4. Compter le nombre de switches découverts
                  n = len(discovered_dpids)
                  logging.info(f"{n} switches découverts. Génération de {n} IPs de management.")
                  
                  # 5. Définir l'IP de base et générer la liste d'IPs
                  base_ip_prefix = "172.18.0."
                  start_octet = 11
                  
                  # Génère une liste de n IPs (ex: 172.18.0.11, 172.18.0.12, ...)
                  static_ips = [f"{base_ip_prefix}{start_octet + i}" for i in range(n)]

                  # 6. Créer le mapping en associant les DPIDs triés aux IPs générées
                  logging.info(f"Switches découverts pour mapping: {discovered_dpids}")
                  logging.info(f"IPs générées: {static_ips}")
                  
                  # Utiliser zip pour associer dpid[i] -> ip[i]
                  for dpid, ip in zip(discovered_dpids, static_ips):
                      mapping[dpid] = ip
                      logging.info(f"  > Mapping {dpid} -> {ip}")
                  
                  # --- FIN DE LA MODIFICATION LOGIQUE ---

          else:
               logging.error("Fallback a échoué: Impossible de joindre NODES_ENDPOINT. Maintien du mapping hardcodé.")
               # Revenir au mapping hardcodé en DERNIER RECOURS
               mapping = {
                  '0000000000000001': '172.18.0.11',
                  '0000000000000002': '172.18.0.12',
               }

      logging.info(f"✅ Mapping final DPID→IP : {mapping}")
      return mapping

    def _make_request(self, method: str, url: str, data: dict = None) -> Tuple[bool, Any]:
        """
        Fonction utilitaire pour effectuer des requêtes API, avec une logique de re-essai
        pour les erreurs 404 (switch non encore découvert).
        """
        full_url = f"{self.controller_url}{url}"
        
        max_retries = 5  # Nombre de tentatives
        retry_delay = 1  # Attente de 1 seconde entre les tentatives

        # --- AJOUT ---
        # Garder une trace de la dernière erreur pour un meilleur débogage
        last_response_text = f"Échec de connexion initial à {url}"
        last_status_code = 0
        # --- FIN AJOUT ---

        for attempt in range(max_retries):
            try:
                response = requests.request(
                    method,
                    full_url,
                    json=data,
                    auth=self.auth,
                    headers=self.headers,
                    timeout=10
                )
                
                # --- AJOUT ---
                # Mettre à jour la dernière réponse à chaque tentative
                last_response_text = response.text
                last_status_code = response.status_code
                # --- FIN AJOUT ---
                
                # Le status_code est < 400, donc c'est un succès
                if response.ok:
                    return True, response.json() if response.content else {"message": "Opération réussie"}

                # Cas spécifique : le switch n'est pas encore prêt (l'erreur 404)
                if response.status_code == 404:
                    logging.warning(f"Attempt {attempt + 1}/{max_retries}: Ressource ODL non trouvée (404) à {url}. Réessai dans {retry_delay}s...")
                    time.sleep(retry_delay)
                    continue # Passe à la tentative suivante de la boucle

                # Pour toute autre erreur HTTP (400, 401, 500...), on échoue immédiatement
                logging.error(f"Erreur HTTP ODL non gérée: {response.status_code} - {response.text}")
                return False, response.text

            except requests.exceptions.RequestException as e:
                # --- MODIFICATION ---
                # Stocker l'erreur de connexion
                last_response_text = str(e)
                last_status_code = -1 # Code pour "erreur de connexion"
                # --- FIN MODIFICATION ---
                logging.error(f"Attempt {attempt + 1}/{max_retries}: ERREUR Connexion ODL: {e}. Réessai dans {retry_delay}s...")
                time.sleep(retry_delay) # On attend aussi en cas de problème réseau
        
        # --- MODIFICATION ---
        # Si la boucle se termine sans succès (après 5 échecs 404 ou 5 échecs de connexion)
        logging.error(f"Échec final de la requête vers {url} après {max_retries} tentatives. (Dernier status: {last_status_code})")
        # Retourner la DERNIÈRE réponse/erreur, pas un message générique
        return False, last_response_text
        # --- FIN MODIFICATION ---

    def _parse_link(self, link: Dict[str, Any]) -> Dict[str, Any] | None:
        """Extrait et normalise les donnÃ©es d'un lien ODL Ã  partir du format topologie/flow:1."""
        
        # Nous cherchons spécifiquement les liens inter-switches openflow
        is_openflow_link = (
            link['source']['source-node'].startswith('openflow:') and
            link['destination']['dest-node'].startswith('openflow:')
        )
        
        if is_openflow_link:
            try:
                # Dans la topologie flow:1, le TP-ID contient l'information DPID:Port
                src_connector_id = link['source']['source-tp']
                dst_connector_id = link['destination']['dest-tp']
                
                # Utiliser la mÃ©thode d'extraction normalisÃ©e
                src_dpid, src_port = self._extract_dpid_port_odl(src_connector_id)
                dst_dpid, dst_port = self._extract_dpid_port_odl(dst_connector_id)
                
                if src_dpid and dst_dpid and src_port is not None and dst_port is not None:
                    return {
                        'src-switch': src_dpid, 
                        'src-port': src_port, 
                        'dst-switch': dst_dpid, 
                        'dst-port': dst_port, 
                    }
            except KeyError as e:
                logging.error(f"Erreur de clÃ© lors du parsing du lien ODL: {e}")

        return None


    def _extract_links_from_topology(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extrait les liens d'une structure de rÃ©ponse ODL (diffÃ©rents formats)."""
        links_formatted = []
        try:
            # 1. Obtenir la structure network-topology (peut Ãªtre la rÃ©ponse complÃ¨te)
            topology_data = data.get('network-topology:network-topology', data)
            
            topologies = topology_data.get('topology', [])
            
            # 2. Parcourir les topologies
            for topo in topologies:
                topo_id = topo.get('topology-id')
                
                # CIBLER TOUS LES LIENS ONDL (y compris flow:1 qui contient les liens physiques)
                if topo_id in ['flow:1', 'ovsdb:1', 'pcep:1', 'network-topology:1']:
                    logging.info(f"ODL Parsing liens de la topologie : {topo_id}")
                    
                    for link in topo.get('link', []):
                        parsed_link = self._parse_link(link)
                        if parsed_link:
                            links_formatted.append(parsed_link)
                            
                    # Si des liens ont été trouvés dans cette topologie, nous pouvons nous arrêter
                    if links_formatted:
                        return links_formatted
                        
        except (KeyError, TypeError) as e:
            logging.error(f"Erreur parsing topologie ODL (clÃ© manquante): {e}")
            
        return links_formatted

    def _extract_dpid_port_odl(self, connector_id: str) -> Tuple[str | None, int | None]:
        """
        Extrait le DPID (format 16 hex) et le port d'un ID de connecteur ODL.
        Ex: 'openflow:1:1' ou 'openflow:00:00:00:00:00:00:00:01:1'
        Retourne: ('0000000000000001', 1)
        """
        try:
            parts = connector_id.split(':')
            
            # Cas 1: openflow:DPID_DECIMAL:PORT (ex: openflow:1:1 pour s1)
            if len(parts) == 3 and parts[1].isdigit():
                # On suppose que l'ID décimal est l'équivalent du DPID
                dpid_int = int(parts[1])
                # Format 16 caractères hexadécimaux
                dpid = f"{dpid_int:016x}"
                port = int(parts[2])
                return dpid, port
                
            # Cas 2: openflow:D1:D2:D3:D4:D5:D6:D7:D8:PORT (format long hex)
            if len(parts) >= 10:
                # Reconstruire le DPID (parties 1 à 8)
                dpid = ''.join(parts[1:9])
                port = int(parts[9])
                return dpid, port

            # Cas de repli : l'ID est juste le DPID
            dpid = parts[-1].zfill(16)
            return dpid, 1 # Port par défaut 1 si on ne peut pas l'extraire
            
        except (IndexError, ValueError) as e:
            logging.error(f"Erreur d'extraction ODL DPID/port pour {connector_id}: {e}")
            return None, None

            
    def get_switches(self) -> Tuple[bool, List[Dict[str, str]]]:
        """RÃ©cupÃ¨re la liste des switches (nodes) au format Floodlight (liste de dicts avec 'switchDPID')."""
        success, data = self._make_request("GET", NODES_ENDPOINT)
        if success:
            nodes = data.get('nodes', {}).get('node', [])
            switches_data = []
            for node in nodes:
                # On utilise la logique de _extract_dpid_port_odl pour normaliser le DPID
                # On n'a besoin que du DPID ici
                dpid, _ = self._extract_dpid_port_odl(node['id'])
                if dpid:
                    switches_data.append({
                        'switchDPID': dpid,
                    })
            return True, switches_data
        return False, data


    def get_links(self) -> Tuple[bool, List[Dict[str, Any]]]:
        """
        RÃ©cupÃ¨re la liste des liens en essayant plusieurs endpoints de topologie ODL. (Solution 3)
        """
        # (Solution 2: Les endpoints les plus courants)
        endpoints_to_try = [
            "/restconf/operational/network-topology:network-topology", # Topologie gÃ©nÃ©rique
            "/restconf/operational/network-topology:network-topology/topology/ovsdb:1", # Topologie OVSDB (souvent la plus complÃ¨te)
            "/restconf/operational/network-topology:network-topology/topology/flow:1" # Topologie Flow/OpenFlow
        ]

        for endpoint in endpoints_to_try:
            logging.info(f"Tentative de dÃ©couverte de liens avec: {endpoint}")
            success, data = self._make_request("GET", endpoint)

            if success:
                links_formatted = self._extract_links_from_topology(data)
                
                # Validation: si on trouve des liens, on retourne le succÃ¨s
                if links_formatted:
                    logging.info(f"Succès! {len(links_formatted)} liens trouvés sur {endpoint}")
                    
                    # --- Ajout des Logs de Débogage (Recommandation 4 déjà dans votre code) ---
                    for link in links_formatted[:3]:
                         logging.info(f"  {link['src-switch'][-4:]} ({link['src-port']}) -> "
                                     f"{link['dst-switch'][-4:]} ({link['dst-port']})")
                    # ----------------------------------------------------------------------
                    
                    return True, links_formatted
                    
            elif not success and isinstance(data, str) and "data-missing" in data:
                logging.warning(f"Endpoint {endpoint}: Topologie non découverte (data-missing 404).")
                continue # Essayer l'endpoint suivant
                
        logging.warning("Aucun lien de topologie ODL trouvé après toutes les tentatives.")
        return True, [] # Retourne succÃ¨s avec liste vide si aucun lien trouvÃ©


        
    def get_hosts(self) -> Tuple[bool, List[Dict[str, Any]]]:
        # ... (Le début reste le même)
        success, switches_data = self.get_switches()
        
        if success:
            hosts = []
            for switch in switches_data:
                dpid = switch['switchDPID']
                # La simulation doit utiliser le DPID normalisé (16 hex)
                hosts.append({
                    'ipv4': [f"10.0.0.{int(dpid, 16)}"], 
                    'attachmentPoint': [{
                        'switch': dpid, 
                        'port': '1' 
                    }]
                })
            return True, hosts
        return False, switches_data

    # --- MÃ‰THODES DE STATISTIQUES (SIMULÃ‰ES POUR LA STABILITÃ‰ DU DASHBOARD) ---

    def get_flow_stats(self) -> Tuple[bool, Dict[str, Dict[str, List[Dict[str, Any]]]]]:
        """
        RÃ©cupÃ¨re les statistiques de flux agrÃ©gÃ©es (simulÃ©es) pour la compatibilitÃ© avec /dashboard.
        """
        success, switches_data = self.get_switches()
        
        if not success:
            return False, "Failed to retrieve switch list."
            
        traffic_stats = {}
        for switch in switches_data:
            dpid = switch['switchDPID']
            # Retourne une structure compatible avec l'ancienne agrÃ©gation Floodlight
            traffic_stats[dpid] = {
                'flows': [{'byteCount': 10_000_000 + random.randint(0, 100_000)}] 
            }
            
        return True, traffic_stats 


    # --- MÃ‰THODES DE GESTION DES FLUX (utilisent le payload YANG) ---

    def push_flow(self, flow_data_flask: dict) -> Tuple[bool, Any]:
        """Pousse une rÃ¨gle de flux vers le commutateur ODL."""
         # Extraction des métadonnées Flask
        dpid = flow_data_flask['switch']
        flow_id = flow_data_flask['flow_id'] 
        flow_name = flow_data_flask['flow_name']
        
        odl_payload = flow_data_flask['odl_payload']

        # Le DPID entrant est un DPID normalisé (16 hex). On le convertit au format ODL : openflow:DPID
        odl_dpid = f"openflow:{int(dpid, 16)}" # Si le DPID est '0000000000000001', ODL l'attend comme 'openflow:1'
        
        url = FLOW_CONFIG_ENDPOINT.format(dpid=odl_dpid, flow_id=flow_id)
        
        logging.info(f"ODL Pushing Flow {flow_name} to {dpid}")
        success, response = self._make_request("PUT", url, data=odl_payload)
        
        if success:
            return True, {"message": f"Flux {flow_name} ajouté avec succès."}
        else:
            return False, response
            
    # Mettre à jour delete_flow pour utiliser le format ODL 'openflow:DPID'
    def delete_flow(self, flow_data: dict) -> Tuple[bool, Any]:
        """Supprime une rÃ¨gle de flux d'un commutateur ODL."""
        # Extraction des métadonnées Flask
        dpid = flow_data['switch']
        flow_id = flow_data['flow_id'] 
        flow_name = flow_data['flow_name']


        # Formatage de l'URL
        odl_dpid = f"openflow:{int(dpid, 16)}" 
        url = FLOW_CONFIG_ENDPOINT.format(dpid=odl_dpid, flow_id=flow_id)
        
        logging.info(f"ODL Deleting Flow {flow_name} on {dpid}")
        success, response = self._make_request("DELETE", url)
        
        if success:
            return True, {"message": f"Flux {flow_name} supprimé avec succès."}
        else:
            return False, response

    def _find_bridge_node_id(self, bridge_name: str) -> str | None:
        """
        Trouve le node-id complet d'un bridge depuis la topologie OVSDB.
        Ex: 'ovsdb://uuid/cbbad00d-690c-420e-8891-828990cc14b0/bridge/s1'
        """
        try:
            success, data = self._make_request(
                "GET",
                "/restconf/operational/network-topology:network-topology/topology/ovsdb:1"
            )
        
            if not success:
                logging.error("Échec de récupération de la topologie pour trouver le node-id.")
                return None

            nodes = data.get('topology', [{}])[0].get('node', [])
        
            for node in nodes:
                node_id = node.get('node-id', '')
                # Vérifier si c'est le bridge recherché
                if node.get('ovsdb:bridge-name') == bridge_name and '/bridge/' in node_id:
                    logging.info(f"✓ Node-id trouvé pour {bridge_name} : {node_id}")
                    return node_id

            logging.error(f"❌ Aucun node-id trouvé pour bridge '{bridge_name}'")
            return None

        except Exception as e:
            logging.error(f"Exception lors de la recherche du node-id : {e}")
            return None


    def create_vxlan_interface(self, dpid: str, vxlan_name: str, remote_ip: str, vni: int) -> Tuple[bool, Any]:
        """Crée une interface VXLAN sur un switch OVS via ODL et récupère son 'ofport'."""
        mgmt_ip = self.dpid_to_mgmt_ip.get(dpid)
        bridge_name = self._get_bridge_name_for_dpid(dpid)
        if not mgmt_ip:
            return False, f"IP de management introuvable pour DPID {dpid}"
  
        time.sleep(2)
        
        bridge_node_id = self._find_bridge_node_id(bridge_name)
        if not bridge_node_id:
            return False, f"Node-id introuvable pour bridge {bridge_name}"
        
        encoded_bridge_node_id = quote(bridge_node_id, safe='')
        url = f"/restconf/config/network-topology:network-topology/topology/ovsdb:1/node/{encoded_bridge_node_id}/termination-point/{vxlan_name}"
        # --- FIN CORRECTION ---

        payload = {
            "network-topology:termination-point": [{
                "tp-id": vxlan_name,
                "ovsdb:name": vxlan_name,
                "ovsdb:interface-type": "ovsdb:interface-type-vxlan", # Utiliser le type préfixé OVSDB
                "ovsdb:options": [
                    {"option": "remote_ip", "value": remote_ip},
                    {"option": "key", "value": str(vni)},
                    {"option": "local_ip", "value": mgmt_ip}
                    # Vous pouvez ajouter "dst_port": "4789" si nécessaire, mais OVS utilise souvent le port par défaut.
                ]
            }]
        }

        logging.info(f"📡 Création VXLAN '{vxlan_name}' sur {bridge_name}")
        logging.info(f"   URL : {url}")
        logging.info(f"   Remote IP : {remote_ip}, VNI : {vni}")
        success, response = self._make_request("PUT", url, data=payload)

        if success:
            logging.info(f"✓ Interface VXLAN '{vxlan_name}' créée, attente de l'ofport...")
            time.sleep(2)  # Attendre l'assignation du port
        
            ofport = self._get_vxlan_ofport(dpid, vxlan_name)
            if ofport:
                logging.info(f"✅ Interface '{vxlan_name}' prête (ofport: {ofport})")
                return True, {"ofport": ofport, "interface_name": vxlan_name, "message": "Interface VXLAN créée"}
            else:
                logging.error(f"❌ Échec récupération ofport pour {vxlan_name}")
                self.delete_vxlan_interface(dpid, vxlan_name)  # Rollback
                return False, f"Échec récupération ofport pour {vxlan_name}"

        logging.error(f"❌ Échec création VXLAN : {response}")
        return success, response

    def delete_vxlan_interface(self, dpid: str, vxlan_name: str) -> Tuple[bool, Any]:

          mgmt_ip = self.dpid_to_mgmt_ip.get(dpid)
          # ===> DÉFINIR bridge_name ICI <===
          bridge_name = self._get_bridge_name_for_dpid(dpid)
          # ===> FIN AJOUT <===
          if not mgmt_ip or not bridge_name: # Vérifier les deux
               return False, f"IP Mngt ou nom bridge introuvable pour DPID {dpid}"

          bridge_node_id = self._find_bridge_node_id(bridge_name)
          if not bridge_node_id:
              # Loguer mais essayer quand même avec l'ancienne méthode d'URL au cas où
              logging.warning(f"Node-id introuvable pour {bridge_name} lors de la suppression. Tentative avec l'ancien format d'URL.")
              # Revenir à l'ancienne méthode d'URL si find_bridge_node_id échoue (pourrait aider au nettoyage)
              encoded_bridge_node_id = quote(f"ovsdb://{mgmt_ip}:6640/bridge/{bridge_name}", safe='')
          else:
                # ===> AJOUTER quote() ICI <===
                encoded_bridge_node_id = quote(bridge_node_id, safe='')
                # ===> FIN AJOUT <===

          url = f"/restconf/config/network-topology:network-topology/topology/ovsdb:1/node/{encoded_bridge_node_id}/termination-point/{vxlan_name}"

          logging.info(f"Suppression VXLAN '{vxlan_name}' sur bridge '{bridge_name}' ({dpid}) via URL: {url}")
          return self._make_request("DELETE", url)

    def _get_vxlan_ofport(self, dpid: str, vxlan_name: str, retries=15, delay=2) -> int | None:
        """
        Récupère l'ofport d'une interface VXLAN depuis la topologie OVSDB complète.
        CORRECTIF : Interroge TOUTE la topologie pour avoir les TPs complets.
        """
        logging.info(f"🚀 === Récupération OFPORT pour '{vxlan_name}' sur DPID {dpid} ===")

        bridge_name = self._get_bridge_name_for_dpid(dpid)
        if not bridge_name:
            logging.error(f"❌ Nom du bridge introuvable pour DPID {dpid}")
            return None

        bridge_node_id = self._find_bridge_node_id(bridge_name)
        if not bridge_node_id:
            logging.error(f"❌ Bridge node-id non trouvé pour {bridge_name}")
            return None

        # ===== CORRECTION MAJEURE : Interroger TOUTE la topologie =====
        url = "/restconf/operational/network-topology:network-topology/topology/ovsdb:1"
        logging.info(f"📡 URL : {url}")

        possible_ofport_keys = ['ovsdb:ofport', 'ofport']

        for attempt in range(retries):
            logging.info(f"🔄 Tentative {attempt + 1}/{retries} (attente {delay}s entre chaque)...")

            success, data = self._make_request("GET", url)
            if not success:
                logging.warning(f"  ⚠️ Échec GET operational")
                time.sleep(delay)
                continue

            try:
                # Parcourir TOUS les nœuds de la topologie
                nodes = data.get("topology", [{}])[0].get("node", [])
            
                # Chercher le bridge correspondant
                target_bridge_node = None
                for node in nodes:
                    if node.get("node-id") == bridge_node_id:
                        target_bridge_node = node
                        logging.info(f"  ✓ Bridge '{bridge_name}' trouvé dans la topologie")
                        break

                if not target_bridge_node:
                    logging.warning(f"  ⚠️ Bridge '{bridge_name}' absent de la topologie (sera créé)")
                    time.sleep(delay)
                    continue

                # Parcourir les termination-points du bridge
                tps = target_bridge_node.get("termination-point", [])
                if not tps:
                    logging.warning(f"  ⚠️ Aucun TP dans le bridge")
                    time.sleep(delay)
                    continue

                logging.info(f"  📋 {len(tps)} termination-points trouvés")

                # Chercher le TP VXLAN
                for tp in tps:
                    tp_id = tp.get("tp-id")
                    tp_name = tp.get("ovsdb:name")

                    # Vérifier si c'est le bon port
                    if tp_id == vxlan_name or tp_name == vxlan_name:
                        logging.info(f"  ✅ Port VXLAN '{vxlan_name}' trouvé !")

                        # Vérifier le type
                        tp_type = tp.get("ovsdb:interface-type")
                        if tp_type != "ovsdb:interface-type-vxlan":
                            logging.warning(f"    ⚠️ Type incorrect: {tp_type}")
                            break

                        # Chercher l'ofport
                        ofport_value = None
                        for key in possible_ofport_keys:
                            if key in tp:
                                ofport_value = tp[key]
                                logging.info(f"    🔑 Clé '{key}' trouvée = {ofport_value}")
                                break

                        if ofport_value is None:
                            logging.warning(f"    ⏳ Port existe MAIS ofport pas encore assigné")
                            logging.debug(f"    📄 Contenu TP: {json.dumps(tp, indent=2)}")
                            break  # Réessayer à la prochaine tentative

                        # Valider l'ofport
                        try:
                            ofport_int = int(ofport_value)
                            if ofport_int > 0:
                                logging.info(f"  🎯 ✅ OFPORT VALIDE : {ofport_int}")
                                return ofport_int
                            else:
                                logging.error(f"    ❌ ofport invalide: {ofport_int}")
                        except (ValueError, TypeError) as e:
                            logging.error(f"    ❌ Erreur conversion: {e}")

                        break  # Sortir de la boucle for tp

            except Exception as e:
                logging.exception(f"  ❌ Exception lors du parsing: {e}")

            # Attendre avant de réessayer
            if attempt < retries - 1:
                logging.info(f"  ⏳ Pause de {delay}s...")
                time.sleep(delay)

        logging.error(f"⛔ === ÉCHEC FINAL après {retries * delay}s ===")
        return None
   
    def _get_bridge_name_for_dpid(self, dpid: str) -> str | None:
        """Trouve le nom du bridge OVS (s1, s2, ...) associé à un DPID."""
        # Simple mapping basé sur la convention commune DPID <-> nom
        try:
            switch_num = int(dpid, 16)
            return f"s{switch_num}"
        except ValueError:
            logging.error(f"Impossible de déduire le nom du bridge pour DPID {dpid}")
            return None 
