package http

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/internal/reference"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

func TestPriorityReference(t *testing.T) {
	var c reference.Comparison
	check := func(input string) {
		c.Op('P')
		c.Input.StringField(input)
		priority, ok := core.ParsePriorityFieldValue(input)
		c.Output.Bool(ok)
		if ok {
			c.Output.StringField(core.SerializePriorityFieldValue(priority))
			d, _ := common.ParseDictionary(input)
			serialized, ok := common.SerializeDictionary(d)
			c.Output.Bool(ok)
			if ok {
				c.Output.StringField(serialized)
			}
		}
	}
	keys := []string{"u", "i", "*", "unused", "k_*.-", "v9", "*v", "i"}
	values := []string{"", "=?1", "=?0", "=0", "=7", "=8", "=100", "=-3", "=3", "=-999999999999999", "=999999999999999.0", "=0.", "=00.01", "=-0.042", "=3.05", "=1.2222", "=1.234", "=:aA==:", "=:aA..:", "=:aA:", "=:aA=:", "=:aA. :", "=::", "=:a  A:", "=\"a\\\"\\\\b\"", "=()", "=(?1 1.2;foo=\"2\"   3;bar)", "=(1;abc;abc=3 );i", "=*", "=token/+./:9"}
	params := []string{"", "; i=1;u=2", ";  i;i=?0;u=1;i", ";abc=4", ";a=4;a=2", ";p=?0"}
	for _, s := range []string{"", "   ", "\t ", "i\t", " u=1\t, i=?0", "u=3,i", "u=6;foo=2,i;test", "i(3)", "i=?1;u;i=?0", "u=5,u=?1", "u=6,u=1", "u=(7)", "i=\"raw\x80\"", "u=3,", "u=0,i,i=(3)", "i=\"", "u=9;", "u=2, i=0"} {
		check(s)
	}
	rng := rand.New(rand.NewSource(89195))
	for i := 0; i < 4000; i++ {
		var members []string
		n := 1 + rng.Intn(5)
		for j := 0; j < n; j++ {
			key := keys[rng.Intn(len(keys))]
			value := values[rng.Intn(len(values))]
			param := params[rng.Intn(len(params))]
			if i%9 == 0 {
				const alphabet = "aAZb012+/.= \t\n"
				seq := make([]byte, rng.Intn(25))
				for j := range seq {
					seq[j] = alphabet[rng.Intn(len(alphabet))]
				}
				value = "=:" + string(seq) + ":"
			}
			members = append(members, key+value+param)
		}
		text := strings.Join(members, ", ")
		check(text)
		b := []byte(text)
		b[rng.Intn(len(b))] = byte(rng.Intn(256))
		check(string(b))
	}
	c.Check(t, "QUICHE_HTTP3_REFERENCE", "3d440ff9c96596c925c7e7396025a2e85dbc51e5a78268128b0f41617b196b56")
}
