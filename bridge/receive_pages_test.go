package bridge

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/Zenoglyphs-VM/zvm-core/znn"
	_ "modernc.org/sqlite"
)

type fixtureDepositSigner struct{}

func (fixtureDepositSigner) Address() znn.Address { return znn.Address{19: 7} }

func (fixtureDepositSigner) SignBlock(_ context.Context, block *znn.AccountBlock) error {
	// The loopback ledger accepts a synthetic hash. The fixture has no keys.
	block.Hash = block.ComputeHash()
	return nil
}

func depositPageFixture(t *testing.T, blocks []*znn.AccountBlock) (*Bridge, func() ([]uint32, []znn.Hash)) {
	t.Helper()
	blocks = slices.Clone(blocks)
	var mu sync.Mutex
	var pages []uint32
	var received []znn.Hash
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode fixture RPC: %v", err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		var result any
		switch req.Method {
		case "ledger.getUnreceivedBlocksByAddress":
			var page, size uint32
			if len(req.Params) != 3 || json.Unmarshal(req.Params[1], &page) != nil ||
				json.Unmarshal(req.Params[2], &size) != nil || size != receivePageSize {
				t.Error("invalid fixture page request")
				return
			}
			pages = append(pages, page)
			count := uint64(len(blocks))
			start := min(uint64(page)*uint64(size), count)
			end := min(start+uint64(size), count)
			result = &znn.BlockList{Count: count, More: end < count, List: blocks[start:end]}
		case "ledger.getFrontierAccountBlock":
		case "ledger.getFrontierMomentum":
			result = &znn.Momentum{Height: 5}
		case "embedded.plasma.getRequiredPoWForAccountBlock":
			result = &znn.RequiredPoW{BasePlasma: 21_000}
		case "ledger.publishRawTransaction":
			var block znn.AccountBlock
			if len(req.Params) != 1 || json.Unmarshal(req.Params[0], &block) != nil {
				t.Error("invalid fixture receive")
				return
			}
			received = append(received, block.FromBlockHash)
			blocks = slices.DeleteFunc(blocks, func(pending *znn.AccountBlock) bool {
				return pending.Hash == block.FromBlockHash
			})
		default:
			t.Errorf("unexpected fixture RPC: %s", req.Method)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}); err != nil {
			t.Errorf("encode fixture RPC: %v", err)
		}
	}))
	t.Cleanup(server.Close)

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	client := znn.NewClient(server.URL)
	bridge, err := New(Config{
		DB:         db,
		L1:         client,
		Vault:      znn.NewSignerAccount(fixtureDepositSigner{}, client, 70),
		MinReceive: map[znn.TokenStandard]*big.Int{znn.ZNN: big.NewInt(100_000_000)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return bridge, func() ([]uint32, []znn.Hash) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(pages), slices.Clone(received)
	}
}

func TestDepositDiscoveryResumesWithinItsWorkBudget(t *testing.T) {
	blocks := make([]*znn.AccountBlock, 251)
	for i := range blocks {
		blocks[i] = deposit(znn.ZNN, 2)
		binary.BigEndian.PutUint64(blocks[i].Hash[:8], uint64(i+1))
	}
	last := blocks[len(blocks)-1].Hash
	bridge, activity := depositPageFixture(t, blocks)
	if err := bridge.receiveDeposits(t.Context()); err != nil {
		t.Fatal(err)
	}
	pages, received := activity()
	if !slices.Equal(pages, []uint32{0, 1, 2, 3}) || len(received) != 50 || bridge.deferred != 150 {
		t.Fatalf("initial work: pages=%v received=%d deferred=%d", pages, len(received), bridge.deferred)
	}

	// A fresh bridge and vault account use the same persisted cursor. The first
	// sweep shortened the queue by one page, leaving one item at its end.
	cfg := bridge.cfg
	cfg.Vault = znn.NewSignerAccount(fixtureDepositSigner{}, cfg.L1, 70)
	restarted, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.receiveDeposits(t.Context()); err != nil {
		t.Fatal(err)
	}
	pages, received = activity()
	if !slices.Equal(pages, []uint32{0, 1, 2, 3, 4, 0, 1, 2}) || len(received) != 100 {
		t.Fatalf("resumed work: pages=%v received=%d", pages, len(received))
	}
	if received[50] != last {
		t.Fatalf("first receive after restart: got %s, want %s", received[50], last)
	}
}

func TestDepositDiscoveryRevisitsEarlierPagesAfterTheQueueShrinks(t *testing.T) {
	block := deposit(znn.QSR, 1)
	block.Hash = znn.Hash{1}
	bridge, activity := depositPageFixture(t, []*znn.AccountBlock{block, block})
	if err := bridge.setMeta("receive_page", 7); err != nil {
		t.Fatal(err)
	}
	if err := bridge.receiveDeposits(t.Context()); err != nil {
		t.Fatal(err)
	}
	pages, received := activity()
	if !slices.Equal(pages, []uint32{7, 0}) || !slices.Equal(received, []znn.Hash{block.Hash}) {
		t.Fatalf("work after the queue shrank: pages=%v received=%v", pages, received)
	}
	if next, err := bridge.meta("receive_page"); err != nil || next != 0 {
		t.Fatalf("cursor after the queue shrank: next=%d err=%v", next, err)
	}
}

func TestDepositDiscoveryKeepsTheFloorWhileAPayoutIsOutstanding(t *testing.T) {
	small := deposit(znn.ZNN, 1)
	small.Amount = znn.BigIntFromUint64(50_000_000)
	small.Hash = znn.Hash{1}
	bridge, activity := depositPageFixture(t, []*znn.AccountBlock{small})
	if _, err := bridge.cfg.DB.Exec(`INSERT INTO payouts
		(id,l2_block,l2_tx,from_addr,to_addr,zts,amount,status,seen_at)
		VALUES (1,1,'fixture','fixture','fixture','fixture','1',?,0)`, StatusPublished); err != nil {
		t.Fatal(err)
	}
	if err := bridge.receiveDeposits(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, received := activity(); len(received) != 0 || bridge.deferred != 1 {
		t.Fatalf("outstanding payout: received=%v deferred=%d", received, bridge.deferred)
	}
	if _, err := bridge.cfg.DB.Exec("UPDATE payouts SET status = ?", StatusPaid); err != nil {
		t.Fatal(err)
	}
	if err := bridge.receiveDeposits(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, received := activity(); !slices.Equal(received, []znn.Hash{small.Hash}) || bridge.deferred != 0 {
		t.Fatalf("settled payout: received=%v deferred=%d", received, bridge.deferred)
	}
}
