from . import db  # Importe l'objet db depuis __init__.py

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
    src_ip = db.Column(db.String(15), nullable=False)
    dst_ip = db.Column(db.String(15), nullable=False)

    # Relation : Un tunnel peut avoir une politique de sécurité
    policy_id = db.Column(db.Integer, db.ForeignKey('security_policy.id'), nullable=True)
    policy = db.relationship('SecurityPolicy', backref='tunnels')

    def to_dict(self):
        return {
            "id": self.id,
            "nom": self.nom,
            "status": self.status,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "policy_id": self.policy_id
        }