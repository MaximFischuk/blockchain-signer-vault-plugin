package entities

type Wallet struct {
	KeyID          string `json:"key_id"`
	Curve          string `json:"curve"`
	PublicKey      string `json:"public_key"`
	DerivationPath string `json:"derivation_path"`
}
