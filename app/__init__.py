import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_jwt_extended import JWTManager
from flask_cors import CORS
import logging


db = SQLAlchemy()
migrate = Migrate()

def create_app():
    app = Flask(__name__)
    
    # ❌ ANCIENNE CONFIGURATION SUPPRIMÉE
    # CORS(app) 
    logging.basicConfig(
    level=logging.INFO,  # ✅ Affiche INFO, WARNING, ERROR
    format='%(levelname)s:%(name)s:%(message)s'
    )

    app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get("DATABASE_URL", "sqlite:///vpn_orchestrator.db")
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY")

    db.init_app(app)
    migrate.init_app(app, db)
    jwt = JWTManager(app)

    # ✅ NOUVELLE CONFIGURATION CORS
    # Applique des règles CORS spécifiques aux routes de l'API et de l'authentification.
    # Ceci autorisera explicitement les requêtes cross-origin avec des en-têtes
    # comme 'Authorization', ce qui est nécessaire pour JWT.
    CORS(app, resources={
        r"/api/*": {"origins": "*"},
        r"/auth/*": {"origins": "*"}
    }, supports_credentials=True)

    from .models import TokenBlocklist
    
    @jwt.token_in_blocklist_loader
    def check_if_token_in_blocklist(jwt_header, jwt_payload):
        jti = jwt_payload["jti"]
        token = TokenBlocklist.query.filter_by(jti=jti).first()
        return token is not None

    # Enregistrement des blueprints
    from .routes import api_bp
    app.register_blueprint(api_bp)
    
    from .auth_routes import auth_bp
    app.register_blueprint(auth_bp)
    
    from .user_routes import user_bp
    app.register_blueprint(user_bp)

    @app.cli.command("seed")
    def seed_db():
        from .models import Role, User
        
        roles = ['Administrateur Réseau', 'Opérateur Réseau', 'Auditeur']
        for r_name in roles:
            if not Role.query.filter_by(name=r_name).first():
                role = Role(name=r_name)
                db.session.add(role)
        db.session.commit()
        print("Rôles créés.")

        if not User.query.filter_by(username='admin').first():
            admin_role = Role.query.filter_by(name='Administrateur Réseau').first()
            if admin_role:
                admin_user = User(
                    username='admin', 
                    role=admin_role,
                    first_name='Admin',
                    last_name='Système',
                    email='admin@vpnsorchestrator.com'
                )
                admin_user.set_password('admin')
                db.session.add(admin_user)
                db.session.commit()
                print("Utilisateur 'admin' créé avec le mot de passe 'admin'.")
            else:
                print("ERREUR: Le rôle 'Administrateur Réseau' n'a pas été trouvé.")

    return app