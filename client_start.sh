#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"

mvn clean package -Pclient

cp src/main/resources/config.properties target/config.properties

cd target

java -jar lightsocks-client.jar -c=config.properties
