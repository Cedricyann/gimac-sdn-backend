import requests
import os

class FloodlightController:
    """
    Classe pour interagir avec un contrôleur SDN Floodlight.
    Permet de récupérer des informations sur le réseau (hôtes) et de gérer les flux.
    """
    def __init__(self):
        """Initialise le contrôleur en définissant les endpoints de l'API."""
        self.controller_url = os.environ.get("FLOODLIGHT_URL", "http://192.168.80.140:8080")
        self.flow_pusher_endpoint = f"{self.controller_url}/wm/staticflowentrypusher/json"
        self.device_manager_endpoint = f"{self.controller_url}/wm/device/"

    def get_hosts(self):
        """
        Récupère la liste des hôtes (devices) découverts par le contrôleur Floodlight.
        Cette fonction remplace la simulation statique par un véritable appel API.
        
        Returns:
            tuple: Un tuple (bool, data) où bool indique le succès de l'opération
                   et data est soit la liste des hôtes, soit un message d'erreur.
        """
        print(f"INFO: Tentative de récupération des hôtes depuis {self.device_manager_endpoint}")
        try:
            # Envoie une requête GET à l'API du gestionnaire de périphériques de Floodlight.
            response = requests.get(self.device_manager_endpoint, timeout=5) # Ajout d'un timeout
            
            # Lève une exception si la requête a échoué (codes 4xx ou 5xx).
            response.raise_for_status()
            
            # Tente de décoder la réponse JSON.
            hosts = response.json()

            # La réponse de Floodlight est directement une liste, on vérifie ce format.
            if not isinstance(hosts, list):
                print(f"ERREUR: La réponse du contrôleur SDN n'est pas une liste d'hôtes valide. Réponse reçue: {hosts}")
                return False, "Format de réponse invalide du contrôleur"

            print(f"INFO: {len(hosts)} hôte(s) découvert(s) avec succès par le contrôleur SDN.")
            return True, hosts

        except requests.exceptions.Timeout:
            print(f"ERREUR: Le contrôleur SDN à l'adresse {self.controller_url} n'a pas répondu à temps.")
            return False, "Timeout lors de la connexion au contrôleur SDN"
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de récupérer les hôtes du contrôleur SDN. Erreur: {e}")
            return False, str(e)
        except ValueError as e: # Gère les erreurs de décodage JSON
            print(f"ERREUR: Impossible de décoder la réponse JSON du contrôleur SDN. Réponse: {response.text}")
            return False, "Réponse JSON invalide du contrôleur"

    def push_flow(self, flow_data):
        """
        Pousse une nouvelle règle de flux statique vers Floodlight.
        
        Args:
            flow_data (dict): Un dictionnaire décrivant la règle de flux.

        Returns:
            tuple: (bool, data) indiquant le succès et la réponse du contrôleur.
        """
        try:
            response = requests.post(self.flow_pusher_endpoint, json=flow_data)
            response.raise_for_status()
            print(f"INFO: Règle de flux '{flow_data.get('name')}' poussée avec succès.")
            return True, response.json()
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de pousser la règle de flux. Erreur: {e}")
            return False, str(e)

    def delete_flow(self, flow_name):
        """
        Supprime une règle de flux statique par son nom.

        Args:
            flow_name (str): Le nom de la règle de flux à supprimer.

        Returns:
            tuple: (bool, data) indiquant le succès et la réponse du contrôleur.
        """
        try:
            payload = {'name': flow_name}
            response = requests.delete(self.flow_pusher_endpoint, json=payload)
            # Ne lève pas d'erreur pour un 404 car cela peut signifier que le flux n'existait déjà plus.
            if response.status_code >= 400 and response.status_code != 404:
                response.raise_for_status()
            print(f"INFO: Règle de flux '{flow_name}' supprimée avec succès (ou n'existait pas).")
            return True, {}
        except requests.exceptions.RequestException as e:
            print(f"ERREUR: Impossible de supprimer la règle de flux '{flow_name}'. Erreur: {e}")
            return False, str(e)