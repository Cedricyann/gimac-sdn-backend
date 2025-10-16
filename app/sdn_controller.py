# vpn_orchestrator/sdn_controller.py
import requests
import os
import json
import logging
import random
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
        self.controller_url = os.environ.get("ODL_URL", "http://192.168.80.137:8181")
        self.auth = (ODL_USER, ODL_PASS)
        self.headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        }

    def _make_request(self, method: str, url: str, data: dict = None) -> Tuple[bool, Any]:
        """
        Fonction utilitaire pour effectuer des requêtes API, avec une logique de re-essai
        pour les erreurs 404 (switch non encore découvert).
        """
        full_url = f"{self.controller_url}{url}"
        
        # --- Début de la modification ---
        max_retries = 5  # Nombre de tentatives
        retry_delay = 1  # Attente de 1 seconde entre les tentatives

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
                logging.error(f"Attempt {attempt + 1}/{max_retries}: ERREUR Connexion ODL: {e}. Réessai dans {retry_delay}s...")
                time.sleep(retry_delay) # On attend aussi en cas de problème réseau
        
        # Si la boucle se termine sans succès
        logging.error(f"Échec final de la requête vers {url} après {max_retries} tentatives.")
        return False, f"Échec final après {max_retries} tentatives."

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

