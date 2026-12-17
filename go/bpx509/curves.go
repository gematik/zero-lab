// Copyright (Change Date see Readme), gematik GmbH
//
// Licensed under the EUPL, Version 1.2 or - as soon they will be approved by the
// European Commission – subsequent versions of the EUPL (the "Licence").
// You may not use this work except in compliance with the Licence.
//
// You find a copy of the Licence in the "Licence" file or at
// https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the Licence is distributed on an "AS IS" basis,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either expressed or implied.
// In case of changes by gematik find details in the "Readme" file.
//
// See the Licence for the specific language governing permissions and limitations under the Licence.
//
// *******
//
// For additional notes and disclaimer from gematik and in case of changes by gematik,
// find details in the "Readme" file.

package bpx509

import (
	"crypto/elliptic"
	"math/big"
	"sync"
)

// P256r1 returns brainpoolP256r1 (RFC 5639 §3.4).
func P256r1() elliptic.Curve { return p256r1() }

// P384r1 returns brainpoolP384r1 (RFC 5639 §3.6).
func P384r1() elliptic.Curve { return p384r1() }

// P512r1 returns brainpoolP512r1 (RFC 5639 §3.7).
func P512r1() elliptic.Curve { return p512r1() }

var p256r1 = sync.OnceValue(func() *curve {
	return newCurve(256, "brainpoolP256r1", domain{
		p:   "A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377",
		n:   "A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7",
		gx:  "8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262",
		gy:  "547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997",
		z:   "3E2D4BD9597B58639AE7AA669CAB9837CF5CF20A2C852D10F655668DFC150EF0",
		tb:  "662C61C430D84EA4FE66A7733D0B76B7BF93EBC4AF2F49256AE58101FEE92B04",
		tgx: "A3E8EB3CC1CFE7B7732213B23A656149AFA142C47AAFBC2B79A191562E1305F4",
		tgy: "2D996C823439C56D7F7B22E14644417E69BCB6DE39D027001DABE8F35B25C9BE",
	})
})

var p384r1 = sync.OnceValue(func() *curve {
	return newCurve(384, "brainpoolP384r1", domain{
		p:   "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53",
		n:   "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565",
		gx:  "1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E",
		gy:  "8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315",
		z:   "41DFE8DD399331F7166A66076734A89CD0D2BCDB7D068E44E1F378F41ECBAE97D2D63DBC87BCCDDCCC5DA39E8589291C",
		tb:  "7F519EADA7BDA81BD826DBA647910F8C4B9346ED8CCDC64E4B1ABD11756DCE1D2074AA263B88805CED70355A33B471EE",
		tgx: "18DE98B02DB9A306F2AFCD7235F72A819B80AB12EBD653172476FECD462AABFFC4FF191B946A5F54D8D0AA2F418808CC",
		tgy: "25AB056962D30651A114AFD2755AD336747F93475B7A1FCA3B88F2B6A208CCFE469408584DC2B2912675BF5B9E582928",
	})
})

var p512r1 = sync.OnceValue(func() *curve {
	return newCurve(512, "brainpoolP512r1", domain{
		p:   "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3",
		n:   "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069",
		gx:  "81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822",
		gy:  "7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892",
		z:   "12EE58E6764838B69782136F0F2D3BA06E27695716054092E60A80BEDB212B64E585D90BCE13761F85C3F1D2A64E3BE8FEA2220F01EBA5EEB0F35DBD29D922AB",
		tb:  "7CBBBCF9441CFAB76E1890E46884EAE321F70C0BCB4981527897504BEC3E36A62BCDFA2304976540F6450085F2DAE145C22553B465763689180EA2571867423E",
		tgx: "640ECE5C12788717B9C1BA06CBC2A6FEBA85842458C56DDE9DB1758D39C0313D82BA51735CDB3EA499AA77A7D6943A64F7A3F25FE26F06B51BAA2696FA9035DA",
		tgy: "5B534BD595F5AF0FA2C892376C84ACE1BB4E3019B71634C01131159CAE03CEE9D9932184BEEF216BD71DF2DADF86A627306ECFF96DBB8BACE198B61E00F8B332",
	})
})

// domain holds the parameters of RFC 5639 §3 in its own notation, in hex: the
// prime p and the order n, the generator of the r1 curve, the factor z that
// maps it onto its twist t1, and B and the generator of the twist.
type domain struct {
	p, n, gx, gy, z, tb, tgx, tgy string
}

// curve is an r1 curve computed on its twist. crypto/elliptic's arithmetic
// for curves of the caller assumes a = -3, which the twist t1 satisfies and
// r1 does not; (x, y) -> (x·z², y·z³) maps r1 onto t1 (RFC 5639 §2.2). The
// approach is that of github.com/ebfe/brainpool.
//
// The arithmetic is not constant-time. That is fine for public data, the
// only data this package sees.
type curve struct {
	params               *elliptic.CurveParams
	twist                *elliptic.CurveParams
	z2, z3, zinv2, zinv3 *big.Int
}

func newCurve(bits int, name string, d domain) *curve {
	p, n := fromHex(d.p), fromHex(d.n)
	power := func(z *big.Int, e int64) *big.Int { return new(big.Int).Exp(z, big.NewInt(e), p) }
	z := fromHex(d.z)
	zinv := new(big.Int).ModInverse(z, p)
	return &curve{
		// B stays nil: CurveParams would compute with it as if a were -3.
		params: &elliptic.CurveParams{Name: name, BitSize: bits, P: p, N: n, Gx: fromHex(d.gx), Gy: fromHex(d.gy)},
		twist: &elliptic.CurveParams{
			Name: name + " (twist)", BitSize: bits, P: p, N: n, B: fromHex(d.tb), Gx: fromHex(d.tgx), Gy: fromHex(d.tgy),
		},
		z2: power(z, 2), z3: power(z, 3), zinv2: power(zinv, 2), zinv3: power(zinv, 3),
	}
}

func fromHex(s string) *big.Int {
	i, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("brainpool: malformed curve constant")
	}
	return i
}

// scale returns (x·fx, y·fy) mod p.
func (c *curve) scale(x, y, fx, fy *big.Int) (*big.Int, *big.Int) {
	sx, sy := new(big.Int).Mul(x, fx), new(big.Int).Mul(y, fy)
	return sx.Mod(sx, c.params.P), sy.Mod(sy, c.params.P)
}

func (c *curve) toTwist(x, y *big.Int) (*big.Int, *big.Int)   { return c.scale(x, y, c.z2, c.z3) }
func (c *curve) fromTwist(x, y *big.Int) (*big.Int, *big.Int) { return c.scale(x, y, c.zinv2, c.zinv3) }

func (c *curve) Params() *elliptic.CurveParams { return c.params }

func (c *curve) IsOnCurve(x, y *big.Int) bool { return c.twist.IsOnCurve(c.toTwist(x, y)) }

func (c *curve) Add(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	tx1, ty1 := c.toTwist(x1, y1)
	tx2, ty2 := c.toTwist(x2, y2)
	return c.fromTwist(c.twist.Add(tx1, ty1, tx2, ty2))
}

func (c *curve) Double(x, y *big.Int) (*big.Int, *big.Int) {
	return c.fromTwist(c.twist.Double(c.toTwist(x, y)))
}

func (c *curve) ScalarMult(x, y *big.Int, k []byte) (*big.Int, *big.Int) {
	tx, ty := c.toTwist(x, y)
	return c.fromTwist(c.twist.ScalarMult(tx, ty, k))
}

func (c *curve) ScalarBaseMult(k []byte) (*big.Int, *big.Int) {
	return c.fromTwist(c.twist.ScalarBaseMult(k))
}
