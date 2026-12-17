package entities

// PrivateKey holds key material and derived public details in memory only.
type PrivateKey struct {
	ID         string `json:"id"`
	KeyType    string `json:"key_type"`
	Curve      string `json:"curve"`
	PrivateKey []byte `json:"-"`
	PublicKey  string `json:"public_key"`
}
