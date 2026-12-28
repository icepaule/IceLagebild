# Lab im AWS-Sandbox-Konto

```mermaid
flowchart LR
  U[Arbeitsplatz mit AWS CLI] -->|SSM-Portweiterleitung| EC2
  subgraph VPC
    EC2[EC2, keine eingehenden Regeln] --> C[Docker: Indexer, Dashboard, Mailpit, App]
  end
  EC2 -->|ausgehend| NET[GitHub, Docker Hub, SSM]
  EC2 -.optional.-> BR[Amazon Bedrock]
```

## Voraussetzungen
AWS CLI mit [Session-Manager-Plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html),
Rechte für CloudFormation, EC2 und IAM, ein Subnetz mit ausgehendem Internetzugang.

## Aufbau
```sh
aws cloudformation deploy --stack-name lagebild-lab --template-file aws/lagebild-lab.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides VpcId=vpc-XXXX SubnetId=subnet-XXXX
aws cloudformation describe-stacks --stack-name lagebild-lab --query 'Stacks[0].Outputs'
```
Die Ausgaben enthalten die beiden Tunnel-Befehle. Danach <http://localhost:5601/app/dashboards> und <http://localhost:8025>.

## Optional: Zusammenfassung über Bedrock
Stack mit `EnableBedrock=true` anlegen, Modellzugriff im Konto freischalten, auf der Instanz in `config/demo/config.json`:
`"llm": {"provider": "bedrock", "region": "<Region>", "model": "<Modell-ID aus der Bedrock-Konsole>"}`, dann
`docker compose -f lab/docker-compose.yml up -d --build app`.

## Abbau
```sh
aws cloudformation delete-stack --stack-name lagebild-lab
```

## Stand der Prüfung
Vorlage mit `cfn-lint` geprüft, Compose-Lab lokal gelaufen. **In einem AWS-Konto wurde die Vorlage noch nicht ausgerollt**,
der Bedrock-Aufruf ist ungetestet. Kosten: eine t3.large mit 40 GB, solange der Stack besteht.
