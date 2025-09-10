FROM python:3.10-slim

WORKDIR /app

COPY requirements.txt requirements.txt
RUN pip install -r requirements.txt

COPY . .

# Indiquer à Flask où se trouve notre application
ENV FLASK_APP=run:app

EXPOSE 5000

# Lancer l'application avec la commande "flask run"
CMD ["flask", "run", "--host=0.0.0.0"]