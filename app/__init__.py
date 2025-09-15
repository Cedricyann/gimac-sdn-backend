# Fichier : app/__init__.py

import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_jwt_extended import JWTManager
from flask_cors import CORS

db = SQLAlchemy()
migrate = Migrate()

def create_app():
    """Crée et configure une instance de l'application Flask."""
    app = Flask(__name__)

    # --- 1. Charger les configurations ---
    app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get("DATABASE_URL")
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY")

    # --- 2. Initialiser les extensions ---
    db.init_app(app)
    migrate.init_app(app, db)
    jwt = JWTManager(app)
    CORS(app)

    # --- 3. Enregistrer les Blueprints ---
    from .routes import api_bp
    app.register_blueprint(api_bp)
    from .auth_routes import auth_bp
    app.register_blueprint(auth_bp)

    # --- 4. Ajouter la commande CLI "seed" ---
    @app.cli.command("seed")
    def seed_db():
        """Crée les rôles initiaux et un utilisateur admin."""
        from .models import Role, User
        
        roles = ['Administrateur Réseau', 'Opérateur Réseau', 'Auditeur']
        for r_name in roles:
            if not Role.query.filter_by(name=r_name).first():
                role = Role(name=r_name)
                db.session.add(role)
        db.session.commit()
        print("Rôles créés.")

        if not User.query.filter_by(username='admin').first():
            # LIGNE CRUCIALE 1 : On trouve le rôle 'Administrateur Réseau'
            admin_role = Role.query.filter_by(name='Administrateur Réseau').first()
            if admin_role:
                # LIGNE CRUCIALE 2 : On assigne le rôle à l'utilisateur
                admin_user = User(username='admin', role=admin_role)
                # LIGNE CRUCIALE 3 : On définit le bon mot de passe
                admin_user.set_password('admin')
                db.session.add(admin_user)
                db.session.commit()
                print("Utilisateur 'admin' créé avec le mot de passe 'admin'.")
            else:
                print("ERREUR: Le rôle 'Administrateur Réseau' n'a pas été trouvé.")

    return app