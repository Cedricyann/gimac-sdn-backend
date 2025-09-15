# Dans app/sdn_controller.py
import requests
import os

class FloodlightController:
    def __init__(self):
        self.controller_url = os.environ.get("FLOODLIGHT_URL", "http://localhost:8080")
        self.flow_pusher_endpoint = f"{self.controller_url}/wm/staticflowentrypusher/json"
        self.device_manager_endpoint = f"{self.controller_url}/wm/device/" # <-- AJOUTER CETTE LIGNE

    def get_hosts(self):
        """
        Récupère la liste des hôtes. 
        NOTE : CETTE FONCTION EST ACTUELLEMENT SIMULÉE POUR LE DÉVELOPPEMENT.
        """
        print("ATTENTION: Le contrôleur SDN est simulé. Utilisation d'une fausse liste d'hôtes.")
        
        # Voici notre fausse liste d'hôtes. Vous pouvez modifier ces données
        # pour simuler la topologie de votre réseau final.
        fake_hosts = [
            {
                "ipv4": ["10.0.0.1"],
                "mac": ["00:00:00:00:00:01"],
                "attachmentPoint": [{"switchDPID": "00:00:00:00:00:00:00:01", "port": "1"}]
            },
            {
                "ipv4": ["10.0.0.2"],
                "mac": ["00:00:00:00:00:02"],
                "attachmentPoint": [{"switchDPID": "00:00:00:00:00:00:00:01", "port": "2"}]
            },
            {
                "ipv4": ["10.0.0.3"],
                "mac": ["00:00:00:00:00:03"],
                "attachmentPoint": [{"switchDPID": "00:00:00:00:00:00:00:02", "port": "1"}]
            }
        ]
        return True, fake_hosts

    def push_flow(self, flow_data):
        """Pousse une nouvelle règle de flux vers Floodlight."""
        try:
            # On utilise maintenant self.flow_pusher_endpoint
            response = requests.post(self.flow_pusher_endpoint, json=flow_data)
            response.raise_for_status()
            print(f"INFO: Règle de flux '{flow_data.get('name')}' poussée avec succès.")
            return True, response.json()
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de pousser la règle de flux. Erreur: {e}")
            return False, str(e)

    def delete_flow(self, flow_name):
        """Supprime une règle de flux par son nom."""
        try:
            payload = {'name': flow_name}
            # On utilise maintenant self.flow_pusher_endpoint
            response = requests.delete(self.flow_pusher_endpoint, json=payload)
            if response.status_code >= 400:
                response.raise_for_status()
            print(f"INFO: Règle de flux '{flow_name}' supprimée avec succès.")
            return True, {}
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de supprimer la règle de flux '{flow_name}'. Erreur: {e}")
            return False, str(e)