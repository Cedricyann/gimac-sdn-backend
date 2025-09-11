# app/sdn_controller.py

import requests
import os

class FloodlightController:
    def __init__(self):
        # L'URL du contrôleur est récupérée depuis les variables d'environnement
        self.controller_url = os.environ.get("FLOODLIGHT_URL", "http://localhost:8080")
        self.api_endpoint = f"{self.controller_url}/wm/staticflowentrypusher/json"
        self.device_manager_endpoint = f"{self.controller_url}/wm/device/"

    def get_hosts(self):
        """Récupère la liste des hôtes connus par le contrôleur."""
        try:
            response = requests.get(self.device_manager_endpoint)
            response.raise_for_status()
            # On ne retourne que les hôtes qui ont une adresse IPv4
            hosts = [
                device for device in response.json().get('devices', []) 
                if device.get('ipv4')
            ]
            return True, hosts
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de récupérer la liste des hôtes. Erreur: {e}")
            return False, []

    def push_flow(self, flow_data):
        """Pousse une nouvelle règle de flux vers Floodlight."""
        try:
            response = requests.post(self.api_endpoint, json=flow_data)
            response.raise_for_status() # Lève une exception si le statut est une erreur (4xx ou 5xx)
            print(f"INFO: Règle de flux '{flow_data.get('name')}' poussée avec succès.")
            return True, response.json()
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de pousser la règle de flux. Erreur: {e}")
            return False, str(e)

    def delete_flow(self, flow_name):
        """Supprime une règle de flux par son nom."""
        try:
            # L'API de Floodlight supprime avec une requête DELETE contenant le nom de la règle dans le corps
            payload = {'name': flow_name}
            response = requests.delete(self.api_endpoint, json=payload)
            # L'API peut retourner 204 No Content en cas de succès, ce qui est normal
            if response.status_code >= 400:
                 response.raise_for_status()
            print(f"INFO: Règle de flux '{flow_name}' supprimée avec succès.")
            return True, {}
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de supprimer la règle de flux '{flow_name}'. Erreur: {e}")
            return False, str(e)