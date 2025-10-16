# vpn_orchestrator/models.py

from . import db
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
from sqlalchemy.ext.hybrid import hybrid_property

class Member(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(80), unique=True, nullable=False)
    code = db.Column(db.String(10), unique=True, nullable=False)
    ip_simulee = db.Column(db.String(15), nullable=True)
    status = db.Column(db.String(20), nullable=False, default='active')
    date_created = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "nom": self.nom,
            "code": self.code,
            "ip_simulee": self.ip_simulee,
            "status": self.status,
            "joinDate": self.date_created.isoformat()
        }

class SecurityPolicy(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(80), unique=True, nullable=False)
    description = db.Column(db.String(255), nullable=True)
    date_created = db.Column(db.DateTime, default=datetime.utcnow)

    @hybrid_property
    def tunnels_count(self):
        return len(self.tunnels)

    def to_dict(self, include_rules=False):
        data = {
            "id": self.id,
            "nom": self.nom,
            "description": self.description,
            "tunnelsCount": self.tunnels_count,
            "created": self.date_created.isoformat() if self.date_created else None
        }
        if include_rules:
            data['rules'] = [rule.to_dict() for rule in self.rules]
        return data

class VpnTunnel(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(80), unique=True, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='INACTIVE')
    description = db.Column(db.String(255), nullable=True)
    tunnel_type = db.Column(db.String(30), nullable=False, default='FLOW_BASED')
    vni = db.Column(db.Integer, nullable=True)
    protocol = db.Column(db.String(10), nullable=True, default='ANY')
    source_port = db.Column(db.Integer, nullable=True)
    destination_port = db.Column(db.Integer, nullable=True)
    date_created = db.Column(db.DateTime, default=datetime.utcnow)
    src_member_id = db.Column(db.Integer, db.ForeignKey('member.id'), nullable=False)
    dst_member_id = db.Column(db.Integer, db.ForeignKey('member.id'), nullable=False)
    src_member = db.relationship('Member', foreign_keys=[src_member_id])
    dst_member = db.relationship('Member', foreign_keys=[dst_member_id])
    tunnel_flows = db.relationship('TunnelFlow', backref='tunnel', lazy=True, cascade="all, delete-orphan")
    policy_id = db.Column(db.Integer, db.ForeignKey('security_policy.id'), nullable=True)
    policy = db.relationship('SecurityPolicy', backref='tunnels')

    def to_dict(self):
        return {
            "id": self.id,
            "nom": self.nom,
            "status": self.status,
            "description": self.description,
            "tunnel_type": self.tunnel_type,
            "vni": self.vni,      
            "protocol": self.protocol,
            "sourcePort": self.source_port,
            "destPort": self.destination_port,
            "created": self.date_created.isoformat(),
            "source": self.src_member.to_dict(),
            "destination": self.dst_member.to_dict(),
            "policy_id": self.policy_id
        }

class TunnelFlow(db.Model):
    """
    Représente une règle de flux spécifique qui compose un tunnel VPN.
    Ceci lie l'objet abstrait VpnTunnel aux configurations réelles sur le réseau.
    """
    id = db.Column(db.Integer, primary_key=True)
    flow_name = db.Column(db.String(255), nullable=False)
    switch_dpid = db.Column(db.String(255), nullable=False)
    flow_details = db.Column(db.JSON, nullable=False) # Stocke la règle de flux complète
    
    # Clé étrangère pour lier ce flux à un tunnel
    tunnel_id = db.Column(db.Integer, db.ForeignKey('vpn_tunnel.id'), nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "flow_name": self.flow_name,
            "switch_dpid": self.switch_dpid,
            "flow_details": self.flow_details,
            "tunnel_id": self.tunnel_id
        }

class Role(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, nullable=False)
    users = db.relationship('User', backref='role', lazy='dynamic')

    def __repr__(self):
        return f'<Role {self.name}>'
        
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name
        }

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), index=True, unique=True, nullable=False)
    password_hash = db.Column(db.String(256))
    role_id = db.Column(db.Integer, db.ForeignKey('role.id'))
    first_name = db.Column(db.String(80), nullable=True, default='')
    last_name = db.Column(db.String(80), nullable=True, default='')
    email = db.Column(db.String(120), unique=True, nullable=True)
    phone_number = db.Column(db.String(20), nullable=True)
    avatar_url = db.Column(db.String(255), nullable=True)
    two_factor_secret = db.Column(db.String(16), nullable=True)
    two_factor_enabled = db.Column(db.Boolean, default=False, nullable=False)
    preferences = db.Column(db.JSON, nullable=True)
    date_created = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'role': self.role.name if self.role else None,
            'first_name': self.first_name,
            'last_name': self.last_name,
            'email': self.email,
            'phone_number': self.phone_number,
            'avatar_url': self.avatar_url,
            'preferences': self.preferences or {},
            'two_factor_enabled': self.two_factor_enabled,
            'date_created': self.date_created.isoformat() if self.date_created else None,
            'last_login': self.last_login.isoformat() if self.last_login else None
        }

class FlowRule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(10), nullable=False)
    protocol = db.Column(db.String(10), nullable=False)
    source_port = db.Column(db.String(50), nullable=True, default='*')
    dest_port = db.Column(db.String(50), nullable=True, default='*')
    policy_id = db.Column(db.Integer, db.ForeignKey('security_policy.id'), nullable=False)
    policy = db.relationship('SecurityPolicy', backref=db.backref('rules', lazy=True, cascade="all, delete-orphan"))

    def to_dict(self):
        return {
            "id": self.id,
            "action": self.action,
            "protocol": self.protocol,
            "sourcePort": self.source_port,
            "destPort": self.dest_port,
        }

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, server_default=db.func.now())
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.String(255), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    resource_type = db.Column(db.String(50), nullable=True)
    resource_id = db.Column(db.Integer, nullable=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    user = db.relationship('User', backref='audit_logs')

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "user": self.user.username if self.user else "Anonymous",
            "action": self.action,
            "details": self.details,
            "ip_address": self.ip_address,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id
        }

class TokenBlocklist(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    jti = db.Column(db.String(36), nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)