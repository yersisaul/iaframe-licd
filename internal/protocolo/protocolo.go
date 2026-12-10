// Package protocolo define los mensajes entre el motor de IaFrame (contenedor o .exe) y el agente iaframe-licd, y los de la
// solicitud de activación que viaja al fabricante. Una petición JSON por conexión y una respuesta JSON; los []byte van en
// base64 estándar (codificación por defecto de encoding/json), que Python lee con base64.b64decode.
package protocolo

// Operaciones del agente.
const (
	OpEstado    = "estado"    // Versión del agente y si hay TPM y AK
	OpHardware  = "hardware"  // Componentes de la huella heredada (board_serial, machine_id, mac), leídos en nativo
	OpSolicitud = "solicitud" // Material TPM para la solicitud de licencia (crea la AK si no existe)
	OpPrueba    = "prueba"    // Desafío: activa la credencial de la licencia, cita del TPM sobre el nonce y lease exclusivo
	OpLiberar   = "liberar"   // Libera el lease del cliente (apagado ordenado del motor)
)

// Códigos de error estables (el motor decide con ellos, no con el texto).
const (
	CodigoSinTPM        = "sin_tpm"
	CodigoSinAK         = "sin_ak"
	CodigoLeaseOcupado  = "lease_ocupado"
	CodigoCredencial    = "credencial_invalida"
	CodigoPeticion      = "peticion_invalida"
	CodigoInterno       = "error_interno"
	CodigoOpDesconocida = "op_desconocida"
)

// LongitudNonce es la longitud de los nonces de las citas: algunos TPM no admiten más de 20 bytes de qualifyingData.
const LongitudNonce = 20

type Peticion struct {
	Op         string      `json:"op"`
	Nonce      []byte      `json:"nonce,omitempty"`
	Cliente    string      `json:"cliente,omitempty"`
	Credencial *Credencial `json:"credencial,omitempty"`
}

// Credencial es el desafío de MakeCredential (attest.EncryptedCredential) que emite el fabricante dentro de la licencia.
type Credencial struct {
	Credential []byte `json:"credential"`
	Secret     []byte `json:"secret"`
}

type EK struct {
	PublicoDER     []byte `json:"publico_der"`               // SubjectPublicKeyInfo (PKIX, DER)
	CertificadoDER []byte `json:"certificado_der,omitempty"` // Certificado del fabricante guardado en la NV del TPM
	CertificadoURL string `json:"certificado_url,omitempty"` // fTPM de Intel/AMD: el certificado se descarga del fabricante
}

// AK son los AttestationParameters de go-attestation (estructuras TPM 2.0 serializadas).
type AK struct {
	Public            []byte `json:"public"`             // TPMT_PUBLIC
	CreateData        []byte `json:"create_data"`        // TPMS_CREATION_DATA
	CreateAttestation []byte `json:"create_attestation"` // TPMS_ATTEST
	CreateSignature   []byte `json:"create_signature"`   // TPMT_SIGNATURE
}

// Cita es un TPM2_Quote: Quote es un TPMS_ATTEST y Firma un TPMT_SIGNATURE de la AK.
type Cita struct {
	Nonce []byte `json:"nonce"`
	Quote []byte `json:"quote"`
	Firma []byte `json:"firma"`
}

// SolicitudTPM es el bloque "tpm" de la solicitud de licencia.
type SolicitudTPM struct {
	Version    int      `json:"version"`
	Fabricante string   `json:"fabricante,omitempty"`
	EKs        []EK     `json:"eks"`
	CadenaDER  [][]byte `json:"cadena_der,omitempty"` // Intermedias de la EK guardadas en la NV del TPM (Intel PTT): no se pueden descargar
	AK         AK       `json:"ak"`
	Cita       Cita     `json:"cita"` // Nonce = SHA-256(AK.Public)[:20]; da al fabricante el reloj del TPM en la solicitud
}

// Hardware son los componentes de la huella heredada, con la misma semántica que utils/hardware_fingerprint.py.
type Hardware struct {
	BoardSerial string `json:"board_serial"`
	MachineID   string `json:"machine_id"`
	MAC         string `json:"mac"`
}

type Respuesta struct {
	OK          bool          `json:"ok"`
	Codigo      string        `json:"codigo,omitempty"`
	Error       string        `json:"error,omitempty"`
	Version     string        `json:"version,omitempty"`
	TPM         *SolicitudTPM `json:"tpm,omitempty"`
	Hardware    *Hardware     `json:"hardware,omitempty"`
	Cita        *Cita         `json:"cita,omitempty"`
	Secreto     []byte        `json:"secreto,omitempty"`
	LeaseTTLS   int           `json:"lease_ttl_s,omitempty"`
	ReintentarS int           `json:"reintentar_s,omitempty"`
	TieneTPM    bool          `json:"tiene_tpm,omitempty"`
	TieneAK     bool          `json:"tiene_ak,omitempty"`
}

func Fallo(codigo, mensaje string) Respuesta {
	return Respuesta{OK: false, Codigo: codigo, Error: mensaje}
}
