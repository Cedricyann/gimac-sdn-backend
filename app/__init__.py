import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate

# Initialiser l'extension de base de données
db = SQLAlchemy()
migrate = Migrate()

def create_app():
    """Crée et configure une instance de l'application Flask."""
    app = Flask(__name__)

    # Charger la configuration
    db_url = os.environ.get("DATABASE_URL")
    app.config['SQLALCHEMY_DATABASE_URI'] = db_url
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    # Initialiser l'extension avec l'application
    db.init_app(app)
    migrate.init_app(app, db)

    # Importer et enregistrer les routes (endpoints)
    from .routes import api_bp
    app.register_blueprint(api_bp)

    # Enregistrer la commande CLI pour créer la BDD
   # @app.cli.command("create-db")
    #def create_db_command():
     #   """Crée les tables de la base de données."""
      #  db.create_all()
       # print("Base de données initialisée !")

    return app