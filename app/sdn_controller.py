# vpn_orchestrator/sdn_controller.py
import requests
import os

class FloodlightController:
    """
    Classe pour interagir avec un contrôleur SDN Floodlight.
    """
    def __init__(self):
        """Initialise le contrôleur en définissant les endpoints de l'API."""
        self.controller_url = os.environ.get("FLOODLIGHT_URL", "http://192.168.80.140:8080")
        self.flow_pusher_endpoint = f"{self.controller_url}/wm/staticflowentrypusher/json"
        self.device_manager_endpoint = f"{self.controller_url}/wm/device/all/json"
        # ✅ NOUVEAUX ENDPOINTS
        self.switches_endpoint = f"{self.controller_url}/wm/core/controller/switches/json"
        self.links_endpoint = f"{self.controller_url}/wm/topology/links/json"
        self.flow_stats_endpoint = f"{self.controller_url}/wm/core/switch/all/flow/json"

    # vpn_orchestrator/sdn_controller.py

# ... (le reste de votre classe FloodlightController)

    def get_hosts(self):
        """
        Récupère la liste des hôtes/devices connectés au réseau via le contrôleur Floodlight.
        La réponse de Floodlight est un objet, nous le transformons en liste.
        """
        print(f"INFO: Tentative de récupération des hôtes depuis {self.device_manager_endpoint}")
        try:
            # On utilise un timeout un peu plus long pour être sûr
            response = requests.get(self.device_manager_endpoint, timeout=10)
            response.raise_for_status() # Lève une exception pour les erreurs HTTP (4xx, 5xx)
            
            # La réponse de Floodlight est un dictionnaire/objet
            devices_data = response.json()
            
            # Validation que la réponse est bien un dictionnaire
            if not isinstance(devices_data, dict):
                print(f"ERREUR: La réponse du contrôleur n'est pas un dictionnaire d'hôtes valide. Reçue: {devices_data}")
                return False, "Format de réponse invalide du contrôleur (attendu: dictionnaire)"

            # On transforme le dictionnaire des appareils en une liste plate
            # C'est la correction clé : on prend les valeurs du dictionnaire
            all_hosts = []
            for device_list in devices_data.values():
                if isinstance(device_list, list):
                    all_hosts.extend(device_list)

            print(f"INFO: {len(all_hosts)} hôte(s) découvert(s) avec succès.")
            return True, all_hosts

        except requests.exceptions.Timeout:
            print(f"ERREUR: Le contrôleur SDN à l'adresse {self.controller_url} n'a pas répondu à temps.")
            return False, "Timeout lors de la connexion au contrôleur SDN"
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de récupérer les hôtes du contrôleur SDN. Erreur: {e}")
            return False, str(e)
        except ValueError: # Erreur de décodage JSON
            print(f"ERREUR: Impossible de décoder la réponse JSON du contrôleur. Réponse: {response.text}")
            return False, "Réponse JSON invalide du contrôleur"

    def push_flow(self, flow_data):
        # ... (votre méthode existante)
        try:
            response = requests.post(self.flow_pusher_endpoint, json=flow_data)
            response.raise_for_status()
            print(f"INFO: Règle de flux '{flow_data.get('name')}' poussée avec succès.")
            return True, response.json()
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de pousser la règle de flux. Erreur: {e}")
            return False, str(e)

    def delete_flow(self, flow_name):
        # ... (votre méthode existante)
        try:
            payload = {'name': flow_name}
            response = requests.delete(self.flow_pusher_endpoint, json=payload)
            if response.status_code >= 400 and response.status_code != 404:
                response.raise_for_status()
            print(f"INFO: Règle de flux '{flow_name}' supprimée avec succès (ou n'existait pas).")
            return True, {}
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de supprimer la règle de flux '{flow_name}'. Erreur: {e}")
            return False, str(e)
            
    # ✅ NOUVELLE MÉTHODE: Récupérer les commutateurs
    def get_switches(self):
        """Récupère la liste des commutateurs connectés au contrôleur."""
        try:
            response = requests.get(self.switches_endpoint, timeout=5)
            response.raise_for_status()
            return True, response.json()
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de récupérer les commutateurs. Erreur: {e}")
            return False, str(e)

    # ✅ NOUVELLE MÉTHODE: Récupérer les liens
    def get_links(self):
        """Récupère la liste des liens entre les commutateurs."""
        try:
            response = requests.get(self.links_endpoint, timeout=5)
            response.raise_for_status()
            return True, response.json()
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de récupérer les liens. Erreur: {e}")
            return False, str(e)

    # ✅ NOUVELLE MÉTHODE: Récupérer les statistiques de flux
    def get_flow_stats(self):
        """Récupère les statistiques de tous les flux sur tous les commutateurs."""
        try:
            response = requests.get(self.flow_stats_endpoint, timeout=5)
            response.raise_for_status()
            return True, response.json()
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de récupérer les statistiques de flux. Erreur: {e}")
            return False, str(e)