# Utiliser une image Java complète (JDK) car nous avons besoin de compiler
FROM openjdk:8-jdk

# Variables pour les versions des dépendances, comme dans votre script
ENV THRIFT_VERSION="0.14.1"
ENV NETTY_VERSION="4.1.66.Final"

# Mettre à jour et installer toutes les dépendances en une seule fois
RUN apt-get update && apt-get install -y \
    git \
    ant \
    wget

# Définir le répertoire de travail
WORKDIR /opt

# Cloner le dépôt et les sous-modules
RUN git clone https://github.com/floodlight/floodlight.git && \
    cd floodlight && \
    git submodule init && \
    git submodule update

# Se placer dans le dossier de Floodlight pour la suite
WORKDIR /opt/floodlight

# Télécharger les bonnes versions des bibliothèques et supprimer les anciennes
# C'est une étape clé de votre script que nous reproduisons ici
RUN wget -O "lib/libthrift-${THRIFT_VERSION}.jar" "https://repo1.maven.org/maven2/org/apache/thrift/libthrift/${THRIFT_VERSION}/libthrift-${THRIFT_VERSION}.jar" && \
    wget -O "lib/netty-all-${NETTY_VERSION}.jar" "https://repo1.maven.org/maven2/io/netty/netty-all/${NETTY_VERSION}/netty-all-${NETTY_VERSION}.jar" && \
    rm -f lib/libthrift-0.9.0.jar && \
    rm -f lib/netty-all-4.0.31.Final.jar

# Compiler le projet
RUN ant

# Exposer les ports
EXPOSE 6653 8080

# La commande finale pour simplement DÉMARRER le contrôleur
CMD ["java", "-jar", "target/floodlight.jar"]