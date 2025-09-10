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