from . import db  # Importe l'objet db depuis __init__.py
from werkzeug.security import generate_password_hash, check_password_hash

class Member(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(80), unique=True, nullable=False)
    code = db.Column(db.String(10), unique=True, nullable=False)
    ip_simulee = db.Column(db.String(15), nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "nom": self.nom,
            "code": self.code,
            "ip_simulee": self.ip_simulee
        }

class SecurityPolicy(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(80), unique=True, nullable=False)
    # Plus tard, nous ajouterons des règles ici

    def to_dict(self):
        return {
            "id": self.id,
            "nom": self.nom
        }

class VpnTunnel(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(80), unique=True, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='INACTIVE')
    # On supprime src_ip et dst_ip pour les remplacer par des relations
    # src_ip = db.Column(db.String(15), nullable=False)
    # dst_ip = db.Column(db.String(15), nullable=False)

    # Relation : Un tunnel a un membre source et un membre destination
    src_member_id = db.Column(db.Integer, db.ForeignKey('member.id'), nullable=False)
    dst_member_id = db.Column(db.Integer, db.ForeignKey('member.id'), nullable=False)

    src_member = db.relationship('Member', foreign_keys=[src_member_id])
    dst_member = db.relationship('Member', foreign_keys=[dst_member_id])
    # --------------------

    # Relation : Un tunnel peut avoir une politique de sécurité
    policy_id = db.Column(db.Integer, db.ForeignKey('security_policy.id'), nullable=True)
    policy = db.relationship('SecurityPolicy', backref='tunnels')

    def to_dict(self):
        return {
            "id": self.id,
            "nom": self.nom,
            "status": self.status,
            # On inclut maintenant les noms et IPs des membres liés
            "source": self.src_member.to_dict(),
            "destination": self.dst_member.to_dict(),
            "policy_id": self.policy_id
        }
class Role(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, nullable=False)
    users = db.relationship('User', backref='role', lazy='dynamic')

    def __repr__(self):
        return f'<Role {self.name}>'
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), index=True, unique=True, nullable=False)
    password_hash = db.Column(db.String(256))

    # Ajout de la clé étrangère pour lier à un rôle
    role_id = db.Column(db.Integer, db.ForeignKey('role.id'))

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'role': self.role.name if self.role else None
        }
class FlowRule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(10), nullable=False)  # ex: 'ALLOW' ou 'DENY'
    protocol = db.Column(db.String(10), nullable=False) # ex: 'TCP' ou 'UDP'
    port = db.Column(db.Integer, nullable=False)       # ex: 443

    # Relation : Une règle appartient à une politique de sécurité
    policy_id = db.Column(db.Integer, db.ForeignKey('security_policy.id'), nullable=False)
    policy = db.relationship('SecurityPolicy', backref=db.backref('rules', lazy=True))

    def to_dict(self):
        return {
            "id": self.id,
            "action": self.action,
            "protocol": self.protocol,
            "port": self.port,
            "policy_id": self.policy_id
        }
class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, server_default=db.func.now())
    action = db.Column(db.String(100), nullable=False) # ex: 'CREATE_TUNNEL'
    details = db.Column(db.String(255), nullable=True) # ex: "Tunnel 'TUNNEL_X' créé"
    ip_address = db.Column(db.String(45), nullable=True)
    resource_type = db.Column(db.String(50), nullable=True) # Ex: 'TUNNEL', 'MEMBER'
    resource_id = db.Column(db.Integer, nullable=True)     # Ex: L'ID du tunnel ou du membre affecté


    # Relation : L'action a été réalisée par un utilisateur
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    user = db.relationship('User', backref='audit_logs')

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "user": self.user.username,
            "action": self.action,
            "details": self.details,
            "ip_address": self.ip_address,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id      
        }