# iaframe-licd

Agente de licencia de IaFrame. Ata la licencia v2 al chip **TPM 2.0** del equipo, en lugar de a valores que se pueden
falsificar desde un contenedor o una máquina virtual (machine-id, serial de la placa, MAC).

| Pieza | Qué es | Dónde se usa |
|---|---|---|
| `iaframe-licd` | Agente: habla con el TPM y responde al host IaFrame | Cada equipo cliente (servicio de Windows o contenedor/systemd en Linux) |
| `licd-emisor` | Herramienta del fabricante: prepara el bloque `tpm` de la licencia v2 | Equipo del fabricante, junto a licence-generator |

## Cómo funciona

1. Sin licencia, el host IaFrame pide al agente los datos del TPM: la EK (identidad del chip, con su certificado de fabricante) y una AK (llave de firma creada dentro del TPM). Van en la solicitud de licencia que se descarga desde la web del core.
2. El fabricante genera la licencia con licence-generator, que llama a `licd-emisor`. Este comprueba que la EK es de un fabricante de TPM real (`raices_ek/`) y que la AK es de ese TPM, y cifra un secreto que **solo ese TPM** puede descifrar.
3. Cada 30 s el host manda al agente un desafío aleatorio. El TPM descifra el secreto y firma el desafío con su AK. El host comprueba las dos cosas con los datos de la licencia, que van firmados por el fabricante.

- Una licencia copiada a otro equipo no funciona: otro TPM no puede descifrar el secreto ni firmar con esa AK.
- Dos hosts no pueden usar el mismo TPM a la vez: el agente da un lease exclusivo de 90 s que el host renueva.
- Las licencias temporales vencen también según el reloj del TPM, que no se puede atrasar desde el sistema.
- El agente solo escucha en el propio equipo: socket Unix `/run/iaframe-licd/agent.sock` en Linux y `127.0.0.1:47811` en Windows.

## Requisitos del equipo

TPM 2.0 activo en la BIOS/UEFI: "Intel PTT", "AMD fTPM" o un TPM discreto.

- **Linux:** debe existir `/dev/tpmrm0` (`ls -l /dev/tpmrm0`).
- **Windows:** `Get-Tpm` (PowerShell como administrador) debe mostrar `TpmPresent : True` y `TpmReady : True`.

## Instalación

### Linux con Docker (lo normal)

Los compose del host (`iaframe/docker/compose.yml` y `compose.standalone.yml`) ya incluyen el agente: no hay que hacer nada aparte.

Solo el agente, por ejemplo para revisar el TPM de un equipo antes de instalar IaFrame:

```bash
docker compose -f deploy/compose.yml up -d
docker exec iaframe-licd iaframe-licd estado
```

La imagen `ghcr.io/yersisaul/iaframe-licd` es pública: no hace falta `docker login`.

### Linux sin Docker (systemd)

```bash
curl -LO https://github.com/yersisaul/iaframe-licd/releases/download/v1.0.0/iaframe-licd_linux_amd64   # arm64: _linux_arm64
sudo install -m 0755 iaframe-licd_linux_amd64 /usr/local/bin/iaframe-licd
sudo install -m 0644 deploy/iaframe-licd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now iaframe-licd
sudo iaframe-licd estado
```

### Windows

Viene en el paquete de IaFrame. `servicio_windows.ps1 -Accion instalar` lo registra como el servicio `IaFrameLicd`. A mano, desde PowerShell como administrador:

```powershell
C:\IaFrame\iaframe-licd.exe instalar        # servicio IaFrameLicd: arranque automático y reinicio tras fallo
C:\IaFrame\iaframe-licd.exe estado
Get-Service IaFrameLicd
C:\IaFrame\iaframe-licd.exe desinstalar
```

## Comandos

```text
iaframe-licd servir      [--escuchar unix:/run/iaframe-licd/agent.sock | tcp:127.0.0.1:47811] [--estado DIR]
iaframe-licd estado      TPM, AK, hardware y emisor de la EK de este equipo (sale con 1 si no hay TPM)
iaframe-licd raices-ek   [--salida raices_ek]  Cadena de la EK hasta la raíz del fabricante; guarda la raíz para raices_ek/
iaframe-licd version
iaframe-licd instalar    (Windows) servicio IaFrameLicd
iaframe-licd desinstalar (Windows)

licd-emisor --solicitud solicitud_licencia.json --raices raices_ek/ [--gracia-dias 7]
licd-emisor --solicitud solicitud_licencia.json --sin-validar-ek    # solo pruebas: ek_validado=false
```

Ejemplo de `iaframe-licd estado`:

```json
{
  "tiene_tpm": true,
  "tiene_ak": true,
  "tpm": {
    "fabricante": "INTC",
    "eks": [{ "tipo": "RSA", "sha256": "…", "emisor": "CN=…Intel…", "certificado_url": "https://ekop.intel.com/…" }]
  },
  "hardware": { "board_serial": "…", "machine_id": "…", "mac": "…" },
  "version": "v1.1.0"
}
```

`sin_certificado: true` significa que el TPM no trae certificado de fabricante: ese equipo no puede recibir una licencia v2 validada.

En Windows, `estado` ejecutado desde una cuenta que no es la del servicio (LocalSystem) muestra `tiene_ak: false` y el aviso
`Keyset does not exist`: la AK es una llave del proveedor PCP de la cuenta del servicio. Es normal (`nota_ak` lo explica).

## Raíces de fabricante para `licence-generator/raices_ek/`

`licd-emisor` solo emite una licencia v2 si el certificado de la EK del equipo encadena hasta un certificado raíz de
`raices_ek/`. Para saber cuál es, ejecute en un equipo de cada fabricante o familia de TPM (no hace falta administrador):

```powershell
C:\IaFrame\iaframe-licd.exe raices-ek --salida C:\raices_ek
```

```bash
docker exec iaframe-licd iaframe-licd raices-ek --salida /var/lib/iaframe-licd/raices_ek   # queda en el volumen iaframe-licd-estado
```

Muestra la cadena completa, la verifica igual que `licd-emisor` y guarda la raíz en PEM (`.crt`). Compruebe la huella SHA-256
de la raíz con la que publica el fabricante y copie el `.crt` a `licence-generator/raices_ek/`: una raíz cubre a todos los
equipos de ese fabricante. Las intermedias no hace falta copiarlas:

- Las que el TPM guarda en su NV (Intel PTT: `CSME … PTT` → `Kernel CA` → `ROM CA`, propias de cada chip) viajan en la
  solicitud (`tpm.cadena_der`, desde v1.1.0).
- Las demás las descarga `licd-emisor` de la URL de AIA de cada certificado (Intel: `tsci.intel.com`).

Ejemplo en un portátil Intel Alder Lake (PTT):

```text
1. [EK]          emisor CN=CSME ADL PTT  01SVN                         origen TPM
2. [intermedia]  CN=CSME ADL PTT  01SVN                                origen TPM
3. [intermedia]  CN=CSME ADL SVN01 Kernel CA                           origen TPM
4. [intermedia]  CN=CSME ADL ROM CA                                    origen TPM
5. [intermedia]  ODCA 2 CSME P_ADL 00002983 Issuing CA                 origen tsci.intel.com
6. [intermedia]  ODCA CA2 CSME Intermediate CA                         origen tsci.intel.com
7. [RAÍZ]        OnDie CA Root Cert Signing (Intel Corporation)        origen tsci.intel.com
   SHA-256: beb40bb7507b33967226aa80e084749fbb6593893c642e818d682e9a8d07fc24
✓ cadena verificada
```

## Estado y recuperación

La AK queda en `/var/lib/iaframe-licd` (volumen `iaframe-licd-estado` en Docker) o en `%ProgramData%\IaFrame\licd` (Windows). Va cifrada por el propio TPM: copiarla a otro equipo no sirve.

Hay que pedir la licencia de nuevo desde la web si:

- se borra esa carpeta o el volumen (`docker compose down -v`);
- se limpia el TPM desde la BIOS o con `Clear-Tpm`;
- se cambia la placa base.

## Desarrollo

```bash
go test ./...      # necesita cgo y libssl-dev: el simulador de TPM de go-tpm-tools
go vet ./... && GOOS=windows go vet ./...
docker build -t iaframe-licd .
# Vector de pruebas del host y de licence-generator (regenerar si cambia el formato de la cita o la credencial)
GENERAR_VECTOR=../iaframe/tests/datos/vector_licencia_tpm.json go test ./internal/agente -run TestFlujoCompleto
```

## Releases

`.github/workflows/ci.yml`: en cada push o PR a `main`, vet y pruebas. Con un tag `vX.Y.Z`:

- binarios en la release de GitHub: `iaframe-licd_windows_amd64.exe`, `iaframe-licd_linux_amd64`, `iaframe-licd_linux_arm64`, `licd-emisor_windows_amd64.exe`, `licd-emisor_linux_amd64` y `SHA256SUMS`;
- imagen `ghcr.io/yersisaul/iaframe-licd:X.Y.Z`, `:X.Y` y `:X`.

```bash
git tag vX.Y.Z && git push origin vX.Y.Z
```

No necesita secretos. El CI de iaframe descarga `iaframe-licd_windows_amd64.exe` de la última release para el paquete de Windows.
