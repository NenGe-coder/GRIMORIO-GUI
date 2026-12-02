# Fase 3 — Etapa 1: Investigación Técnica y Matriz de Capacidades (Revisión Final)

> **Estado:** Etapa 1 en revisión técnica. **No se han implementado generadores**, **no se ha iniciado la Etapa 2** y **no se ha cerrado formalmente la Etapa 1**.
>
> **Deuda técnica pendiente (Fase 2.2):** la Fase 2.2 **no está aprobada** todavía. Permanecen registrados los 6 fallos reportados durante la ejecución manual previa (y las correcciones posteriores sobre `safe-json.js`, `ir-validator.js`, `parser-engine.js` e `ir-normalizer.js`), pendientes de re-ejecución manual de las `63` pruebas en `tests/runner.html`.

---

## 1. Investigación técnica oficial — Cisco IOS 15.x

Se distinguen explícitamente cuatro dimensiones de versión por capacidad:
1. **`introducedIn`** (versión de introducción documentada).
2. **`documentedVersionScope`** (alcance de la fuente consultada).
3. **`releaseConstraints` / `cryptoPackageRequirements`** (restricciones por release y paquete criptográfico `-k9`).
4. **`validatedVersion`**: **`null`** en todas las capacidades hasta ejecutar pruebas y fixtures reproducibles en Etapas 2 y 3.

### 1.1 Acceso administrativo (`managementAccess`)
- **SSH (`ip ssh version`):** `ip ssh version [1 | 2]` / `no ip ssh version` (`config#`). Exige paquete criptográfico `-k9`, `ip domain-name` y par de claves RSA. Alcance documentado: `Cisco IOS 15M&T`.
  - Fuentes: [Cisco IOS Security Command Reference - ip ssh version](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-s1-cr-i3.html) | [Configure Secure Shell on Cisco IOS](https://www.cisco.com/c/en/us/support/docs/security-vpn/secure-shell-ssh/4145-ssh-00.html).
- **Líneas VTY (`transport input`):** `transport input {all | none | ssh | telnet | ...}` (`config-line#`). Rango VTY dependiente de plataforma; `ssh` exige `-k9`. Alcance: `Cisco IOS 15M&T`.
  - Fuente: [Cisco IOS Terminal Services Command Reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/terminal/command/reference/tr-book/tr-t1.html).
- **HTTP / HTTPS (`ip http server` / `ip http secure-server`):** estado inicial de HTTP dependiente de imagen/plataforma; `ip http secure-server` exige `-k9` y certificado/PKI trustpoint. Alcance: `Cisco IOS 15M&T`.
  - Fuente: [Cisco IOS IP Application Services Command Reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipapp/command/iap-cr-book/iap-cr-i1.html).

### 1.2 Cuentas locales y AAA (`localAuthAndAaa`)
- **`username ... algorithm-type {md5 | scrypt | sha256} secret`:** introducido en **`15.3(3)M`** (no generalizar a `<= 15.2`).
  - Estado de fuente: el enlace directo específico de la página del comando `username` queda **pendiente de verificación sin ambigüedad** (`officialUrl: null`), manteniendo la capacidad en `provisional`.
- **`enable algorithm-type {md5 | scrypt | sha256} secret`:** introducido en **`15.3(3)M3`** (posterior a `15.3(3)M` base; integrado en `15.5(1)S`+). Tipo 8 (PBKDF2-HMAC-SHA-256) y Tipo 9 (scrypt) no reversibles.
  - Fuente: [Cisco IOS Security Command Reference - enable algorithm-type](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/cmd/sec-cr-book/sec-cr-e1.html).
- **`service password-encryption`:** Tipo 7 reversible únicamente para Tipo 0; sin requisito `-k9`.
  - Fuente: [Cisco IOS Security Command Reference: Commands S to Z](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-s1-cr-s3.html).
- **`aaa new-model`:** marco AAA global (`Cisco IOS 15M&T`).
  - Fuente: [Cisco IOS Security Configuration Guide: Securing User Services (15M&T)](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_usr_aaa/configuration/15-mt/sec-usr-aaa-15-mt-book.html).

### 1.3 Logging, NTP, SNMP, Switchport L2 y ACLs
- **Logging (`logging host`, `logging buffered`, `service timestamps`):** [Basic System Management Configuration Guide (15M&T)](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/systemmgmt/configuration/15-mt/sysm-15-mt-book.html).
- **NTP (`ntp server`):** [Basic System Management Command Reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/systemmgmt/command/syc-cr-book/syc-cr-nt1.html).
- **SNMP (`snmp-server community`, `snmp-server user`):** [snmp-server community](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/command/sner-cr-book/sner-s1.html#wp2553942044) | [snmp-server user](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/command/sner-cr-book/sner-s2.html#wp3567675306). Privacidad SNMPv3 (`priv aes/3des/des`) requiere `-k9`.
- **Switchport L2 (`switchport mode`):** estado **`desconocido`** (`officialUrl: null`); no válido en puertos L3 nativos de routers y sin URL oficial específica de Catalyst IOS 15.x verificada (se evita extrapolar IOS-XE 17.9).
- **ACL estándar (`ip access-list`):** [Cisco IOS IP Addressing Services Command Reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipman/command/ipman-cr-book/ip1.html#wp2997184718).

---

## 2. Investigación técnica oficial — MikroTik RouterOS 7.x

### 2.1 Gestión, Usuarios, AAA, Logging, NTP y Firewall
- **SSH (`/ip/ssh`):** [SSH Manual](https://help.mikrotik.com/docs/spaces/ROS/pages/3284999/SSH). `strong-crypto` (default `no`). Detalles de firmas legacy varían según subversión menor de 7.x (no generalizar cambios concretos de `7.16` o `7.20` a toda la serie `7.x`).
- **Servicios (`/ip/service`):** [Services Manual](https://help.mikrotik.com/docs/spaces/ROS/pages/3283334/Services).
- **Usuarios y AAA (`/user`, `/user/aaa`):** [User](https://help.mikrotik.com/docs/spaces/ROS/pages/3280144/User) | [User Management AAA](https://help.mikrotik.com/docs/spaces/ROS/pages/7929772/User+Management+AAA+Groups+and+RADIUS).
- **Logging (`/system/logging` y `action`):** [Log Manual](https://help.mikrotik.com/docs/spaces/ROS/pages/3211289/Log).
- **NTP (`/system/ntp/client`):** [NTP Manual](https://help.mikrotik.com/docs/spaces/ROS/pages/95682613/NTP) (introducido en RouterOS `7.0`; sintaxis distinta de v6).
- **Firewall (`/ip/firewall/filter`):** [Firewall Manual](https://help.mikrotik.com/docs/spaces/ROS/pages/250708066/Firewall).

### 2.2 SNMP (`/snmp` y `/snmp/community`) — Separación IPv4 / IPv6
- Fuentes oficiales: [SNMP (spaces/ROS)](https://help.mikrotik.com/docs/spaces/ROS/pages/133038165/SNMP) y [SNMP (display/ROS)](https://help.mikrotik.com/docs/display/ROS/SNMP).
- **Valor predeterminado IPv4 documentado:** `0.0.0.0/0` (confirmado en la documentación oficial de `/snmp community` para la comunidad por defecto `public`).
- **Compatibilidad IPv6 del parámetro `addresses`:** el parámetro acepta prefijos IPv4 e IPv6.
- **Valor predeterminado IPv6 (`documentedIpv6Default`):** **`unknown`**. Aunque en salidas de consola (`print detail`) de ciertas versiones de RouterOS v7 se ha observado `addresses=::/0`, no existe confirmación documental oficial unívoca que demuestre `::/0` como predeterminado IPv6 uniforme en toda la serie 7.x; por lo tanto, no se declara `::/0` como default oficial.
- **Requisitos mantenidos:** `authentication-password` y `encryption-password` >= 8 caracteres; `authentication-protocol`: `MD5 | SHA1 | SHA256 | SHA384 | SHA512`; `encryption-protocol`: `DES | AES` (`AES` = AES-128 RFC 3826).

### 2.3 Bridge VLAN Filtering vs. Hardware Offload por switch chip
- Fuentes oficiales: [Bridging and Switching](https://help.mikrotik.com/docs/spaces/ROS/pages/3281041/Bridging+and+Switching), [Bridge VLAN Table](https://help.mikrotik.com/docs/display/ROS/Bridge#Bridge-BridgeVLANTable), [Bridge Hardware Offloading](https://help.mikrotik.com/docs/spaces/ROS/pages/7798788/Bridging+and+Switching#BridgingandSwitching-BridgeHardwareOffloading) y [Switch Chip Features](https://help.mikrotik.com/docs/display/ROS/Switch+Chip+Features).
- **Soporte funcional en software (`interfaces.bridge_vlan_filtering`):** soportado por software en CPU en todo RouterOS v7 (`/interface/bridge` con `vlan-filtering=yes`, `/interface/bridge/port`, `/interface/bridge/vlan` e `/interface/vlan`), incluyendo dispositivos CRS1xx/CRS2xx y equipos con chips Atheros. *Nota de versión:* en **RouterOS v7.16+** se documenta manejo dinámico automático de reglas switch-CPU al crear `/interface/vlan` sobre bridge con `vlan-filtering=yes`; este detalle específico no debe generalizarse a subversiones `7.0–7.15`.
- **Hardware Offload (`interfaces.bridge_vlan_hardware_offload`, flag `H`):** depende **estrictamente del switch chip concreto** (no asignar por familia comercial sin identificar el chip del modelo):
  - **Con soporte simultáneo de `vlan-filtering=yes` + Hardware Offload (`hw=yes`):** chips **Marvell Prestera** (presentes en determinados modelos CRS3xx/CRS4xx/CRS5xx según ficha técnica), **`88E6393X`**, **`88E6191X`**, **`88E6190`**, **`EN7523`**, **`MT7621`**, **`MT7531`** y **`RTL8367`**.
  - **Restricciones documentadas de chip:**
    - `88E6393X`, `88E6191X`, `88E6190` y `EN7523` gestionan límites de tasa mediante `egress-rate`/`ingress-rate` en `/interface/ethernet/switch/port`.
    - `88E6393X`, `88E6191X` y `88E6190` soportan bonding offloaded (`802.3ad`, `balance-xor`, `active-backup`) pero limitado a hashing de transmisión **Layer 2** (a diferencia de chips Prestera con hashing L2+L3+L4).
  - **Sin Hardware Offload simultáneo con Bridge `vlan-filtering=yes` (requieren configuración heredada para aceleración HW):** chips usados en **CRS1xx / CRS2xx** y chips **Atheros** heredados sí soportan `vlan-filtering` por software en CPU, pero para conmutación VLAN en hardware deben configurarse mediante el menú heredado `/interface/ethernet/switch`.

---

## 3. Afirmaciones sin evidencia suficiente (mantenidas como `provisional` o `desconocido` / `unknown`)

1. **Todas las capacidades en ambos JSON (`verified = 0`, `validatedVersion = null`):** ninguna capacidad está `verificado` porque faltan fixtures reproducibles ejecutados en navegador (Etapas 2 y 3).
2. **`interfaces.l2_switchport_mode` (Cisco IOS 15.x):** estado **`desconocido`** (`officialUrl: null`), sin confirmación documental específica para Catalyst IOS 15.x.
3. **`auth.username_algorithm_type` (Cisco IOS `>= 15.3(3)M`):** estado **`provisional`** con `officialUrl: null` por quedar pendiente confirmar el enlace directo exacto del Command Reference de `username`.
4. **Comportamiento predeterminado IPv6 de `/snmp/community addresses` en MikroTik RouterOS 7.x:** marcado explícitamente como **`unknown`** (solo `0.0.0.0/0` está documentado como default IPv4; la observación de `::/0` en salidas `print detail` queda separada y sin generalización).
5. **Comportamientos específicos de subversiones `7.16` / `7.20` en RouterOS 7.x** (ej. firmas SSH legacy o detalles avanzados de offload/QinQ/IGMP por chip): no generalizados a toda la familia `7.x` y pendientes de verificación granular por subversión/chip.
