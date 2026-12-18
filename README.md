# Dlink-SNMP-API

API для управления коммутаторами D-Link (DES-3028, DES-3526, DES-3200 и совместимые модели с Q-BRIDGE-MIB / IF-MIB) через SNMP.

## Возможности

- **`info`** — модель, имя (`sysName`), точное число физических портов (`dot1dBaseNumPorts`) и базовый MAC коммутатора (`dot1dBaseBridgeAddress`).
- **`vlans`** — полный список VLAN на коммутаторе с `tagged` и `untagged` портами.
- **`get`** — VLAN, `pvid` и `description` (`ifAlias`) для выбранных портов (`"21"`, `"25,21"`, `"1-4"`).
- **`create` / `delete`** — создание и удаление VLAN через `dot1qVlanStaticRowStatus`.
- **`add`** — добавление портов в VLAN (`tagged: true` или `tagged: false`; для `untagged` автоматически выставляются `EgressPorts`, `UntaggedPorts` и `dot1qPvid`, маски выравниваются по фактической длине маски коммутатора).
- **`remove`** — удаление портов из VLAN со сбросом `dot1qPvid` в `1`.
- **`description`** — запись/очистка описания порта через `IF-MIB::ifAlias` (до 32 ASCII-символов с транслитерацией кириллицы).
- **`interfaces`** — список физических, combo, VLAN и системных интерфейсов со статусом и скоростью.
- **`save`** — сохранение конфигурации коммутатора в NVRAM (`agentSaveCfg`).

## Установка

1. Убедитесь, что установлены PHP и расширение `php-snmp`.
2. Склонируйте репозиторий в каталог веб-сервера (например `/var/www/dlink`):
   ```bash
   git clone https://github.com/kirush0280/dlink-snmp-api.git /var/www/dlink
   cd /var/www/dlink
   mkdir -p logs && chmod 2775 logs
   ```
3. Укажите SNMP read-only и read-write community в `config.php`.

## Примеры HTTP API (`POST` JSON)

```bash
# Информация о коммутаторе (модель, физические порты, MAC)
curl -X POST -H "Content-Type: application/json" \
  -d '{"ip":"10.2.0.25","action":"info"}' \
  http://localhost:8888/dlink/snmp_api.php

# VLAN, PVID и описание на портах
curl -X POST -H "Content-Type: application/json" \
  -d '{"ip":"10.2.0.25","action":"get","ports":"21,25"}' \
  http://localhost:8888/dlink/snmp_api.php

# Назначить клиентский порт в access VLAN (untagged + PVID)
curl -X POST -H "Content-Type: application/json" \
  -d '{"ip":"10.2.0.25","action":"add","ports":"21","vlan":116,"tagged":false}' \
  http://localhost:8888/dlink/snmp_api.php

# Записать описание порта (ifAlias)
curl -X POST -H "Content-Type: application/json" \
  -d '{"ip":"10.2.0.25","action":"description","ports":"21","description":"18.12.26 client ]116["}' \
  http://localhost:8888/dlink/snmp_api.php

# Сохранить конфигурацию
curl -X POST -H "Content-Type: application/json" \
  -d '{"ip":"10.2.0.25","action":"save"}' \
  http://localhost:8888/dlink/snmp_api.php
```
