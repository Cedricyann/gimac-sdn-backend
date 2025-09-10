from flask import Flask, request, jsonify

app = Flask(__name__)

# Base de données en mémoire pour nos tests (une simple liste)
members = []
member_id_counter = 1

@app.route('/')
def hello_world():
    return '<h1>Serveur GIMAC SDN - Prêt pour les tests !</h1>'

# Endpoint pour lister tous les membres
@app.route('/api/members', methods=['GET'])
def get_members():
    return jsonify(members)

# Endpoint pour créer un nouveau membre
@app.route('/api/members', methods=['POST'])
def create_member():
    global member_id_counter
    # Récupérer les données JSON envoyées dans la requête
    data = request.get_json()

    # Vérifier que les données nécessaires sont présentes
    if not data or not 'nom' in data or not 'code' in data:
        return jsonify({'error': 'Données manquantes'}), 400

    # Créer le nouvel objet membre
    new_member = {
        'id': member_id_counter,
        'nom': data['nom'],
        'code': data['code'],
        'ip_simulee': data.get('ip_simulee', 'N/A') # Champ optionnel
    }
    members.append(new_member)
    member_id_counter += 1

    # Retourner le membre créé avec le statut HTTP 201 (Created)
    return jsonify(new_member), 201

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)