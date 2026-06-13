# Ataque DNS Spoofing / DNS Poisoning

**Autor:** Jonathan Sención  
**Matrícula:** 20250851  
**Materia:** Seguridad de Redes — ITLA (Instituto Tecnológico de las Américas)

---

## Objetivo del laboratorio
Falsear la resolución DNS del dominio `itla.edu.do` para que la víctima sea redirigida a un **servidor web local controlado por el atacante** (sitio falso), y documentar la contramedida.

## Objetivo del script
`ataque_dns.py` realiza un ataque **Man-in-the-Middle por ARP poisoning** y responde a las consultas DNS de la víctima con una dirección IP falsa (la del atacante), suplantando el registro de `itla.edu.do`.

## Topología
| Equipo | IP | Datos |
|--------|-----|-------|
| Kali (atacante / web falso) | 192.168.10.50 | sirve la página falsa en puerto 80 |
| Ubuntu (víctima) | 192.168.10.101 | gateway 192.168.10.1, DNS 8.8.8.8 |

- Ambos en **VLAN 10**, conectados a SW1/SW2.

## Requisitos
- Kali Linux con Python 3 y **Scapy**.
- Privilegios de **root**.
- Servidor web local (se usa `python3 -m http.server 80`).

## Parámetros utilizados (editables en el script)
- `IFACE` — interfaz (`eth0`)
- `VICTIMA` — IP de la víctima (`192.168.10.101`)
- `GATEWAY` — gateway que la víctima cree usar (`192.168.10.1`)
- `ATACANTE` — IP del atacante / destino falso (`192.168.10.50`)
- `DOMINIO` — dominio a falsear (`itla.edu.do`)

## Funcionamiento del script
1. **ARP poisoning:** el script le indica continuamente a la víctima que el gateway (`192.168.10.1`) está en la MAC del atacante. Así, el tráfico de la víctima hacia afuera pasa primero por Kali.
2. Se **desactiva el reenvío IP** (`ip_forward=0`) para que la consulta DNS real no llegue al servidor legítimo (evita la respuesta verdadera y la condición de carrera).
3. **DNS spoofing:** el script escucha las consultas DNS; cuando la víctima pregunta por `itla.edu.do`, responde con una trama DNS falsificada que apunta a la IP del atacante.
4. La víctima abre `itla.edu.do` y es dirigida al **sitio web falso** servido por Kali.

## Ejecución
```
# Terminal 1 — servidor web falso
mkdir -p /tmp/web
echo "<h1>SITIO FALSO - itla.edu.do interceptado</h1><p>Jonathan Sencion - 20250851</p>" > /tmp/web/index.html
cd /tmp/web && sudo python3 -m http.server 80

# Terminal 2 — ataque
sudo python3 ataque_dns.py
```

## Verificación (desde la víctima Ubuntu)
```
nslookup itla.edu.do      -> responde 192.168.10.50 (Kali)
curl http://itla.edu.do   -> muestra el sitio falso
```
(También puede abrirse `http://itla.edu.do` en el navegador de la víctima.)

## Contramedidas
1. **DHCP Snooping + Dynamic ARP Inspection (DAI)** en los switches, para impedir el ARP poisoning:
   ```
   SW1(config)# ip dhcp snooping
   SW1(config)# ip dhcp snooping vlan 10
   SW1(config)# ip arp inspection vlan 10
   ```
   > En la imagen IOL L2 utilizada, `ip arp inspection` puede no estar soportado; en ese caso se documenta **DHCP Snooping** como mitigación principal del MitM.
2. **DNSSEC** y uso de servidores DNS confiables, que permiten validar la autenticidad de las respuestas DNS.
3. **Entradas ARP estáticas** para el gateway en los hosts críticos.
