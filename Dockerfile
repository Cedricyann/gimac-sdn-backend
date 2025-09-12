FROM python:3.10-slim

WORKDIR /app

COPY requirements.txt requirements.txt
RUN apt-get update && apt-get install -y build-essential libffi-dev
RUN pip install -r requirements.txt

COPY . .

# Indiquer à Flask où se trouve notre application
#ENV FLASK_APP=run:app

EXPOSE 5000

# On lance l'application directement avec Python
CMD ["python", "run.py"]