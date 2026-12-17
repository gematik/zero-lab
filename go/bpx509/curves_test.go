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
	"math/rand/v2"
	"testing"
)

// reference computes on an r1 curve in affine coordinates with the textbook
// formulas (BSI TR-03111 §2.3.1) and its own coefficients a and b from RFC
// 5639 §3: no twist and nothing of crypto/elliptic. A nil x is the point at
// infinity.
type reference struct {
	curve elliptic.Curve
	a, b  *big.Int
}

var references = []reference{
	{
		P256r1(), fromHex("7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9"),
		fromHex("26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6"),
	},
	{
		P384r1(), fromHex("7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826"),
		fromHex("04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11"),
	},
	{
		P512r1(), fromHex("7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA"),
		fromHex("3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723"),
	},
}

func (r reference) isOnCurve(x, y *big.Int) bool {
	p := r.curve.Params().P
	right := new(big.Int).Mul(x, x)
	right.Add(right, r.a).Mul(right, x).Add(right, r.b).Mod(right, p)
	left := new(big.Int).Mul(y, y)
	return left.Mod(left, p).Cmp(right) == 0
}

func (r reference) add(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	if x1 == nil {
		return x2, y2
	}
	if x2 == nil {
		return x1, y1
	}
	p := r.curve.Params().P
	num, den := new(big.Int), new(big.Int)
	if x1.Cmp(x2) != 0 {
		num.Sub(y2, y1)
		den.Sub(x2, x1)
	} else {
		if y1.Cmp(y2) != 0 || y1.Sign() == 0 {
			return nil, nil
		}
		num.Mul(x1, x1).Mul(num, big.NewInt(3)).Add(num, r.a)
		den.Lsh(y1, 1)
	}
	slope := num.Mul(num, den.ModInverse(den.Mod(den, p), p))
	x := new(big.Int).Mul(slope, slope)
	x.Sub(x, x1).Sub(x, x2).Mod(x, p)
	y := new(big.Int).Sub(x1, x)
	y.Mul(y, slope).Sub(y, y1).Mod(y, p)
	return x, y
}

func (r reference) mult(x, y *big.Int, k []byte) (*big.Int, *big.Int) {
	var qx, qy *big.Int
	for scalar, i := new(big.Int).SetBytes(k), len(k)*8-1; i >= 0; i-- {
		qx, qy = r.add(qx, qy, qx, qy)
		if scalar.Bit(i) == 1 {
			qx, qy = r.add(qx, qy, x, y)
		}
	}
	return qx, qy
}

// same compares a point of crypto/elliptic, whose infinity is (0, 0), with one
// of the reference.
func same(x, y, rx, ry *big.Int) bool {
	if rx == nil {
		return x.Sign() == 0 && y.Sign() == 0
	}
	return x.Cmp(rx) == 0 && y.Cmp(ry) == 0
}

func TestRFC5639DomainParameters(t *testing.T) {
	minusThree := big.NewInt(-3)
	for i, r := range references {
		c := r.curve.(*curve)
		params := c.Params()
		t.Run(params.Name, func(t *testing.T) {
			if params.BitSize != []int{256, 384, 512}[i] || params.P.BitLen() != params.BitSize || params.N.BitLen() != params.BitSize {
				t.Errorf("BitSize %d, p has %d bits, n has %d", params.BitSize, params.P.BitLen(), params.N.BitLen())
			}
			if !params.P.ProbablyPrime(32) || !params.N.ProbablyPrime(32) {
				t.Error("p and n are not both prime")
			}
			if !r.isOnCurve(params.Gx, params.Gy) || !c.IsOnCurve(params.Gx, params.Gy) {
				t.Error("the generator is not on the curve")
			}

			// RFC 5639 §2.2: a' = a·z⁴ and b' = b·z⁶ are the twist's, with a' = -3.
			a := new(big.Int).Mul(r.a, c.z2)
			a.Mul(a, c.z2).Sub(a, minusThree).Mod(a, params.P)
			b := new(big.Int).Mul(r.b, c.z3)
			b.Mul(b, c.z3).Mod(b, params.P)
			if a.Sign() != 0 || b.Cmp(c.twist.B) != 0 {
				t.Error("z does not map the coefficients onto the twist's")
			}
			if x, y := c.toTwist(params.Gx, params.Gy); x.Cmp(c.twist.Gx) != 0 || y.Cmp(c.twist.Gy) != 0 {
				t.Error("z does not map the generator onto the twist's")
			}

			if x, y := c.ScalarBaseMult(params.N.Bytes()); x.Sign() != 0 || y.Sign() != 0 {
				t.Error("[n]G is not the point at infinity")
			}
			x, y := c.ScalarBaseMult(new(big.Int).Sub(params.N, big.NewInt(1)).Bytes())
			if x.Cmp(params.Gx) != 0 || new(big.Int).Add(y, params.Gy).Cmp(params.P) != 0 {
				t.Error("[n-1]G is not -G")
			}
		})
	}
}

// The Diffie-Hellman vectors of RFC 7027 appendix A, read as scalar
// multiplications.
func TestRFC7027Vectors(t *testing.T) {
	type party struct{ d, x, y string }
	for _, v := range []struct {
		curve elliptic.Curve
		a, b  party
		x, y  string
	}{
		{
			P256r1(),
			party{
				"81DB1EE100150FF2EA338D708271BE38300CB54241D79950F77B063039804F1D",
				"44106E913F92BC02A1705D9953A8414DB95E1AAA49E81D9E85F929A8E3100BE5",
				"8AB4846F11CACCB73CE49CBDD120F5A900A69FD32C272223F789EF10EB089BDC",
			},
			party{
				"55E40BC41E37E3E2AD25C3C6654511FFA8474A91A0032087593852D3E7D76BD3",
				"8D2D688C6CF93E1160AD04CC4429117DC2C41825E1E9FCA0ADDD34E6F1B39F7B",
				"990C57520812BE512641E47034832106BC7D3E8DD0E4C7F1136D7006547CEC6A",
			},
			"89AFC39D41D3B327814B80940B042590F96556EC91E6AE7939BCE31F3A18BF2B",
			"49C27868F4ECA2179BFD7D59B1E3BF34C1DBDE61AE12931648F43E59632504DE",
		},
		{
			P384r1(),
			party{
				"1E20F5E048A5886F1F157C74E91BDE2B98C8B52D58E5003D57053FC4B0BD65D6F15EB5D1EE1610DF870795143627D042",
				"68B665DD91C195800650CDD363C625F4E742E8134667B767B1B476793588F885AB698C852D4A6E77A252D6380FCAF068",
				"55BC91A39C9EC01DEE36017B7D673A931236D2F1F5C83942D049E3FA20607493E0D038FF2FD30C2AB67D15C85F7FAA59",
			},
			party{
				"032640BC6003C59260F7250C3DB58CE647F98E1260ACCE4ACDA3DD869F74E01F8BA5E0324309DB6A9831497ABAC96670",
				"4D44326F269A597A5B58BBA565DA5556ED7FD9A8A9EB76C25F46DB69D19DC8CE6AD18E404B15738B2086DF37E71D1EB4",
				"62D692136DE56CBE93BF5FA3188EF58BC8A3A0EC6C1E151A21038A42E9185329B5B275903D192F8D4E1F32FE9CC78C48",
			},
			"0BD9D3A7EA0B3D519D09D8E48D0785FB744A6B355E6304BC51C229FBBCE239BBADF6403715C35D4FB2A5444F575D4F42",
			"0DF213417EBE4D8E40A5F76F66C56470C489A3478D146DECF6DF0D94BAE9E598157290F8756066975F1DB34B2324B7BD",
		},
		{
			P512r1(),
			party{
				"16302FF0DBBB5A8D733DAB7141C1B45ACBC8715939677F6A56850A38BD87BD59B09E80279609FF333EB9D4C061231FB26F92EEB04982A5F1D1764CAD57665422",
				"0A420517E406AAC0ACDCE90FCD71487718D3B953EFD7FBEC5F7F27E28C6149999397E91E029E06457DB2D3E640668B392C2A7E737A7F0BF04436D11640FD09FD",
				"72E6882E8DB28AAD36237CD25D580DB23783961C8DC52DFA2EC138AD472A0FCEF3887CF62B623B2A87DE5C588301EA3E5FC269B373B60724F5E82A6AD147FDE7",
			},
			party{
				"230E18E1BCC88A362FA54E4EA3902009292F7F8033624FD471B5D8ACE49D12CFABBC19963DAB8E2F1EBA00BFFB29E4D72D13F2224562F405CB80503666B25429",
				"9D45F66DE5D67E2E6DB6E93A59CE0BB48106097FF78A081DE781CDB31FCE8CCBAAEA8DD4320C4119F1E9CD437A2EAB3731FA9668AB268D871DEDA55A5473199F",
				"2FDC313095BCDD5FB3A91636F07A959C8E86B5636A1E930E8396049CB481961D365CC11453A06C719835475B12CB52FC3C383BCE35E27EF194512B71876285FA",
			},
			"A7927098655F1F9976FA50A9D566865DC530331846381C87256BAF3226244B76D36403C024D7BBF0AA0803EAFF405D3D24F11A9B5C0BEF679FE1454B21C4CD1F",
			"7DB71C3DEF63212841C463E881BDCF055523BD368240E6C3143BD8DEF8B3B3223B95E0F53082FF5E412F4222537A43DF1C6D25729DDB51620A832BE6A26680A2",
		},
	} {
		t.Run(v.curve.Params().Name, func(t *testing.T) {
			check := func(what string, x, y *big.Int, wantX, wantY string) {
				t.Helper()
				if x.Cmp(fromHex(wantX)) != 0 || y.Cmp(fromHex(wantY)) != 0 {
					t.Errorf("%s = (%X, %X)", what, x, y)
				}
			}
			for _, p := range []struct{ own, peer party }{{v.a, v.b}, {v.b, v.a}} {
				d := fromHex(p.own.d).Bytes()
				x, y := v.curve.ScalarBaseMult(d)
				check("[d]G", x, y, p.own.x, p.own.y)
				x, y = v.curve.ScalarMult(fromHex(p.peer.x), fromHex(p.peer.y), d)
				check("[d]Q", x, y, v.x, v.y)
			}
		})
	}
}

// The curves' arithmetic against the reference, on random points and on the
// cases a formula may miss: doubling, opposite points and infinity.
func TestArithmeticAgainstTheReference(t *testing.T) {
	random := rand.New(rand.NewPCG(5639, 3111)) //nolint:gosec // the same points in every run
	for _, r := range references {
		params := r.curve.Params()
		scalar := func() []byte {
			k := make([]byte, params.BitSize/8)
			for i := range k {
				k[i] = byte(random.Uint32())
			}
			return k
		}
		t.Run(params.Name, func(t *testing.T) {
			for range 20 {
				k, l := scalar(), scalar()
				px, py := r.curve.ScalarBaseMult(k)
				if rx, ry := r.mult(params.Gx, params.Gy, k); !same(px, py, rx, ry) {
					t.Fatalf("[%x]G differs", k)
				}
				qx, qy := r.curve.ScalarMult(px, py, l)
				if rx, ry := r.mult(px, py, l); !same(qx, qy, rx, ry) {
					t.Fatalf("[%x][%x]G differs", l, k)
				}
				if !r.isOnCurve(qx, qy) || !r.curve.IsOnCurve(qx, qy) {
					t.Fatal("a product is not on the curve")
				}

				x, y := r.curve.Add(px, py, qx, qy)
				if rx, ry := r.add(px, py, qx, qy); !same(x, y, rx, ry) {
					t.Error("P + Q differs")
				}
				rx, ry := r.add(px, py, px, py)
				if x, y = r.curve.Double(px, py); !same(x, y, rx, ry) {
					t.Error("2P differs")
				}
				if x, y = r.curve.Add(px, py, px, py); !same(x, y, rx, ry) {
					t.Error("P + P differs")
				}
				if x, y = r.curve.Add(px, py, px, new(big.Int).Sub(params.P, py)); x.Sign() != 0 || y.Sign() != 0 {
					t.Error("P - P is not the point at infinity")
				}
				if x, y = r.curve.Add(px, py, new(big.Int), new(big.Int)); !same(x, y, px, py) {
					t.Error("P + 0 is not P")
				}
			}
		})
	}
}

func TestACurveIsOneValue(t *testing.T) {
	for _, f := range []func() elliptic.Curve{P256r1, P384r1, P512r1} {
		if f() != f() {
			t.Errorf("%s: two calls return different curves, so keys on it do not compare equal", f().Params().Name)
		}
	}
}
