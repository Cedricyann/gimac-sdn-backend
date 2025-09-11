from app import create_app

app = create_app()

if __name__ == '__main__':
    # On remet cette condition pour lancer le serveur
    # Le mode debug n'est plus nécessaire dans le conteneur
    app.run(host='0.0.0.0', port=5000)