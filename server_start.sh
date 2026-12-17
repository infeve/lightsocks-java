#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"

mvn clean package -Pserver

cp src/main/resources/config.properties target/config.properties

cd target

java -jar lightsocks-server.jar -c=config.properties
