package satdevents

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"

	"github.com/epochbtc/satd/clients/go/eventspb"
)

// Category bits for [SubscribeOptions.Categories]. Combine with |.
//
// [CategoryAll] (0, the default) means "all categories" - EXCEPT
// [CategoryTweaks] and [CategoryStatus], which are explicit-request only and
// are NOT part of that expansion, so an existing 0-subscriber never starts
// receiving tweak volume or a new event type after a node upgrade.
const (
	// CategoryAll is the server default: every category except the
	// explicit-request-only ones.
	CategoryAll uint32 = 0
	// CategoryMempool selects mempool events.
	CategoryMempool uint32 = 1
	// CategoryChain selects block connect/disconnect/reorg events.
	CategoryChain uint32 = 2
	// CategoryHeartbeat selects heartbeats.
	CategoryHeartbeat uint32 = 4
	// CategoryTweaks selects BIP 352 silent-payment per-block tweaks (Tier 1
	// client-side scan). Not part of CategoryAll: a subscription must request it
	// explicitly. Requires the node's tweak index (silentpaymentindex=1); a
	// tweaks subscription against a node with it disabled is refused in-band.
	CategoryTweaks uint32 = 8
	// CategoryStatus selects node-health conditions ([Status]). Like
	// CategoryTweaks it is not part of CategoryAll, so a client written against
	// an older node never starts receiving a body it has no parser for. Unlike
	// CategoryTweaks there is no index prerequisite: any node serves it.
	CategoryStatus uint32 = 16
)

const (
	// MaxSPLabelsPerTarget is the server-enforced cap on the number of DISTINCT
	// labels one scan-key target may carry. The server rejects an over-label
	// target; enforcing the same bound client-side turns that into a
	// deterministic error at the call site instead of a silent skip.
	MaxSPLabelsPerTarget = 16
	// MaxSPTargetsPerConnection is the server-enforced cap on scan-key targets
	// per connection. The server silently sheds an over-cap add; a stateful
	// [ResilientWatch] enforces this bound before recording or sending, so it
	// never mirrors and replays a target the server dropped.
	MaxSPTargetsPerConnection = 16
)

// defaultKeepaliveInterval and defaultKeepaliveTimeout match the server's own
// HTTP/2 keepalive settings.
const (
	defaultKeepaliveInterval = 30 * time.Second
	defaultKeepaliveTimeout  = 20 * time.Second
)

// Client is a connected client for the satd satd.events.v1 streaming API.
//
// It is safe for concurrent use: each Subscribe or Watch call opens an
// independent stream over the shared connection. Close it when done.
type Client struct {
	conn *grpc.ClientConn
	rpc  eventspb.NodeEventStreamClient
	// auth is the pre-rendered "Bearer <token>" header value, empty when no
	// token was configured. Held rather than logged - never put it in a String
	// or error message.
	auth string

	allowOldNode bool
	// logger receives the old-node warning; nil means slog.Default().
	logger *slog.Logger

	// compatMu guards what the client last learned from a node's headers.
	compatMu sync.Mutex
	// nodeVersion is the raw satd-version header from the most recent stream.
	nodeVersion string
	// warned and warnedFor record the node version the old-node warning was
	// last logged for, so it is logged once per observed version.
	warned    bool
	warnedFor string
}

type dialConfig struct {
	token string
	// allowInsecureToken is set only by WithInsecureBearerToken: the caller has
	// explicitly accepted sending the token over an unencrypted connection.
	allowInsecureToken bool

	tlsEnabled bool
	caPEM      []byte
	certPEM    []byte
	keyPEM     []byte
	serverName string

	keepalive        bool
	keepaliveEvery   time.Duration
	keepaliveTimeout time.Duration

	extra []grpc.DialOption

	allowOldNode bool
	logger       *slog.Logger
}

// Option configures [Dial].
type Option func(*dialConfig)

// WithBearerToken attaches a bearer token, sent as `authorization: Bearer
// <token>` metadata on every RPC.
//
// The token is only honored when the server enforces auth (-eventsgrpcauth); a
// no-auth (loopback-trust) server ignores it.
//
// The connection must be encrypted. [Dial] returns a [KindInsecureCredential]
// error for a token combined with an insecure transport rather than putting it
// on the wire in the clear. Pair this with [WithTLS] or [WithTLSCAPem], or use
// [WithInsecureBearerToken] to accept the risk explicitly.
func WithBearerToken(token string) Option {
	return func(c *dialConfig) {
		c.token = token
		c.allowInsecureToken = false
	}
}

// WithInsecureBearerToken is [WithBearerToken] but permits sending the token
// over a connection with no transport encryption.
//
// Only for loopback and test harnesses. Over anything else the token is readable
// by every host on the path, and so is everything the stream carries - including
// the BIP 352 scan keys a Tier 2 watch registers, which disclose which outputs
// belong to the receiver.
//
// This is a separate option rather than a flag so that the unsafe choice has to
// be named at the call site, and so that a later switch back to
// [WithBearerToken] cannot silently leave the waiver behind.
func WithInsecureBearerToken(token string) Option {
	return func(c *dialConfig) {
		c.token = token
		c.allowInsecureToken = true
	}
}

// WithTLS enables TLS for the connection, trusting the host's system root CAs
// (for a server with a publicly-trusted certificate). For a private or
// self-signed CA - the usual case for a satd node serving its own certificate -
// use [WithTLSCAPem] instead.
func WithTLS() Option {
	return func(c *dialConfig) { c.tlsEnabled = true }
}

// WithTLSCAPem enables TLS and verifies the server certificate against the PEM
// CA (or self-signed leaf) in pem - the usual choice for a satd node serving
// its own certificate. It replaces the system roots for this connection.
func WithTLSCAPem(pem []byte) Option {
	return func(c *dialConfig) {
		c.tlsEnabled = true
		c.caPEM = pem
	}
}

// WithMTLS enables mutual TLS: present this PEM client certificate and private
// key to a server configured for mTLS (-eventsgrpcmtls).
//
// Combine it with [WithTLSCAPem] to pin the server's CA - without that, the
// SERVER certificate is verified against the system roots, so a self-signed
// satd node (the usual mTLS case) fails the handshake.
func WithMTLS(certPEM, keyPEM []byte) Option {
	return func(c *dialConfig) {
		c.tlsEnabled = true
		c.certPEM = certPEM
		c.keyPEM = keyPEM
	}
}

// WithTLSServerName overrides the certificate name verified during the TLS
// handshake (and sent as SNI). Use it when the endpoint host differs from the
// certificate subject - connecting by IP, or through a proxy. It enables TLS if
// not already enabled.
func WithTLSServerName(name string) Option {
	return func(c *dialConfig) {
		c.tlsEnabled = true
		c.serverName = name
	}
}

// WithKeepalive sets the client-side HTTP/2 keepalive ping interval and timeout,
// overriding the defaults (30s / 20s, matching the server).
func WithKeepalive(interval, timeout time.Duration) Option {
	return func(c *dialConfig) {
		c.keepalive = true
		c.keepaliveEvery = interval
		c.keepaliveTimeout = timeout
	}
}

// WithoutKeepalive disables the client-side HTTP/2 keepalive that [Dial]
// enables by default. Use it when an intermediary is strict about ping
// frequency; the cost is that a silently dead connection is detected only when
// the transport's own timeouts fire.
func WithoutKeepalive() Option {
	return func(c *dialConfig) { c.keepalive = false }
}

// WithAllowOldNode accepts a node two or more minor versions older than this
// SDK.
//
// By default [Client.Subscribe] and [Client.Watch] refuse such a node with
// [ErrNodeTooOld]. With this option they log the same warning as for a node one
// minor version behind and carry on. Meant for a rolling upgrade where the SDK
// side went first. Features added after the node's release are still
// unavailable, and request fields it does not recognise are still ignored.
//
// It does not bypass [ErrSchemaMismatch].
func WithAllowOldNode() Option {
	return func(c *dialConfig) { c.allowOldNode = true }
}

// WithLogger sets where the client logs. Today that is only the warning for a
// node older than this SDK. The default is [slog.Default].
func WithLogger(logger *slog.Logger) Option {
	return func(c *dialConfig) { c.logger = logger }
}

// WithGRPCDialOption passes raw grpc-go dial options through - the escape hatch
// for anything this SDK does not wrap (a custom resolver, interceptors,
// message-size limits, a proxy dialer). They are applied last, so they override
// the SDK's own options where they overlap.
//
// That last property extends to transport credentials, and [Dial]'s
// bearer-token guard cannot see through it. The guard tests the SDK's own view
// of the connection (WithTLS, WithTLSCAPem, an https:// target), so passing
// grpc.WithTransportCredentials here decides the actual transport while leaving
// that view unchanged, in both directions:
//
//   - insecure.NewCredentials() alongside WithTLS and WithBearerToken passes the
//     guard and then sends the token in cleartext;
//   - credentials.NewTLS(cfg) without any WithTLS* option is genuinely
//     encrypted, but the guard sees plaintext and refuses the token. Add
//     WithTLS() as well - the option passed here still wins for the transport,
//     so the custom tls.Config is what is used.
//
// Prefer the WithTLS* options for anything they can express.
func WithGRPCDialOption(opts ...grpc.DialOption) Option {
	return func(c *dialConfig) { c.extra = append(c.extra, opts...) }
}

// Dial connects to a satd node's gRPC streaming endpoint.
//
// target is a gRPC target: usually `host:port`, optionally with an `http://` or
// `https://` scheme (which this SDK strips, for symmetry with the Rust client
// and with the -eventsgrpcbind flag's documentation). An `https://` scheme
// enables TLS with the system roots if no TLS option was given.
//
// Requesting TLS against an explicit `http://` target is refused rather than
// silently downgraded: that combination can only be a mistake, and connecting
// in cleartext would leak the bearer token and the whole event stream while the
// caller believed the link was encrypted.
//
// Dial does not block on the connection coming up; gRPC connects lazily and the
// first Subscribe or Watch surfaces a connection failure. Pass
// [grpc.WithBlock] via [WithGRPCDialOption] if you want the old blocking
// behavior.
func Dial(ctx context.Context, target string, opts ...Option) (*Client, error) {
	cfg := dialConfig{
		keepalive:        true,
		keepaliveEvery:   defaultKeepaliveInterval,
		keepaliveTimeout: defaultKeepaliveTimeout,
	}
	for _, o := range opts {
		o(&cfg)
	}

	endpoint, scheme, err := splitScheme(target)
	if err != nil {
		return nil, err
	}
	switch {
	case scheme == "http" && cfg.tlsEnabled:
		return nil, newError(KindInvalidEndpoint,
			"TLS was requested but the target scheme is http:// - refusing to connect in "+
				"cleartext; drop the scheme or use https://")
	case scheme == "https" && !cfg.tlsEnabled:
		// An https target with no TLS option means TLS with the system roots.
		cfg.tlsEnabled = true
	}

	// A bearer token on an unencrypted connection crosses the network in the
	// clear, and so does everything the stream carries - including the BIP 352
	// scan keys a Tier 2 watch registers. gRPC-Go's own guard does not fire
	// here: it refuses to attach a PerRPCCredentials whose
	// RequireTransportSecurity reports true to an insecure channel, but this SDK
	// attaches the token with metadata.AppendToOutgoingContext, which that check
	// never sees. And a remote-bound node with eventsgrpcauth=1 and no TLS is a
	// supported server configuration, so both ends behave as configured while
	// the credential is on the wire (#521).
	//
	// Checked after the scheme switch above, so an https:// target counts as
	// encrypted whether or not a WithTLS* option was passed.
	if cfg.token != "" && !cfg.allowInsecureToken && !cfg.tlsEnabled {
		return nil, newError(KindInsecureCredential,
			"refusing to send a bearer token to %q over an unencrypted connection; "+
				"use WithTLS or WithTLSCAPem (or an https:// target), or "+
				"WithInsecureBearerToken to accept the risk", redactUserinfo(target))
	}

	creds, err := transportCredentials(&cfg)
	if err != nil {
		return nil, err
	}

	dialOpts := []grpc.DialOption{grpc.WithTransportCredentials(creds)}
	if cfg.keepalive {
		dialOpts = append(dialOpts, grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                cfg.keepaliveEvery,
			Timeout:             cfg.keepaliveTimeout,
			PermitWithoutStream: true,
		}))
	}
	dialOpts = append(dialOpts, cfg.extra...)

	conn, err := grpc.NewClient(endpoint, dialOpts...)
	if err != nil {
		return nil, wrapError(KindConnect, err, "%s", err)
	}
	c := &Client{
		conn:         conn,
		rpc:          eventspb.NewNodeEventStreamClient(conn),
		allowOldNode: cfg.allowOldNode,
		logger:       cfg.logger,
	}
	if cfg.token != "" {
		if !validHeaderValue(cfg.token) {
			_ = conn.Close()
			return nil, newError(KindInvalidToken, "bearer token is not a valid header value")
		}
		c.auth = "Bearer " + cfg.token
	}
	return c, nil
}

// Close releases the underlying connection. Streams opened from this client
// fail after it returns.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Conn exposes the underlying gRPC connection, for callers that need to inspect
// its state or share it. The Client owns it: do not close it directly.
func (c *Client) Conn() *grpc.ClientConn { return c.conn }

// NodeVersion returns the version the node advertised on the most recently
// opened stream, e.g. "0.6.0". It is "" until a stream has been opened, and
// when the node predates the satd-version header (0.5.x and older).
func (c *Client) NodeVersion() string {
	c.compatMu.Lock()
	defer c.compatMu.Unlock()
	return c.nodeVersion
}

// refusalProbe is how long openCheck waits to learn whether a stream that came
// back without a satd version header has already ended. A refusal arrives in
// the same frame as the headers, so its status is available at once; this only
// bounds the wait for a stream that is open and healthy.
const refusalProbe = 100 * time.Millisecond

// openCheck runs the stream-opening checks on the response headers md and
// returns the receive function the caller must use from then on.
//
// A stream the server refuses (Unauthenticated, OutOfRange, ResourceExhausted,
// PermissionDenied, ...) or that something in between answers without speaking
// gRPC (an HTTP error page from a reverse proxy or CDN) ends in a
// trailers-only response, so Header returns empty metadata with no error. That
// is indistinguishable from a node that predates the version header until the
// stream's status is read, so when no version is advertised the stream is
// probed first and its real error is returned instead of NodeTooOld. Only a
// stream that is open and has no version header is judged by the version rule.
func (c *Client) openCheck(md metadata.MD, recv func() (*eventspb.NodeEvent, error)) (func() (*eventspb.NodeEvent, error), error) {
	if len(md.Get(versionHeader)) > 0 {
		return recv, c.checkCompat(md)
	}
	type result struct {
		ev  *eventspb.NodeEvent
		err error
	}
	ch := make(chan result, 1)
	go func() {
		ev, err := recv()
		ch <- result{ev, err}
	}()
	var first *result
	t := time.NewTimer(refusalProbe)
	defer t.Stop()
	select {
	case r := <-ch:
		first = &r
		if r.err != nil && !errors.Is(r.err, io.EOF) {
			return nil, fromStatus(r.err)
		}
	case <-t.C:
	}
	// Replay what the probe consumed, then fall through to the live stream.
	pending := true
	replay := func() (*eventspb.NodeEvent, error) {
		if pending {
			pending = false
			if first == nil {
				r := <-ch
				return r.ev, r.err
			}
			return first.ev, first.err
		}
		return recv()
	}
	return replay, c.checkCompat(md)
}

// checkCompat applies the SDK <-> node compatibility rule to a stream-opening
// response's headers (STABILITY_POLICY.md, "Streaming API & SDK
// compatibility").
func (c *Client) checkCompat(md metadata.MD) error {
	shown, warn, err := c.recordCompat(md)
	if err != nil || !warn {
		return err
	}
	// Logged after recordCompat released compatMu: the handler behind
	// WithLogger is user code, and one that calls NodeVersion (or blocks) must
	// not deadlock or stall every other stream open on this client.
	logger := c.logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Warn(fmt.Sprintf("satd node %s is older than this SDK (%s); features added after "+
		"the node's release are unavailable and request fields it does not recognise are "+
		"ignored. Upgrade the node - connections are refused once it is two minor versions "+
		"behind.", shown, Version),
		"node_version", shown, "sdk_version", Version)
	return nil
}

// recordCompat records the advertised version and decides, under compatMu,
// whether the stream is refused or the old-node warning is due. It returns the
// node version as shown in the warning.
func (c *Client) recordCompat(md metadata.MD) (shown string, warn bool, err error) {
	raw, node := nodeVersionFromMD(md)
	c.compatMu.Lock()
	defer c.compatMu.Unlock()
	c.nodeVersion = raw

	if schema := schemaFromMD(md); schema != schemaVersion {
		return "", false, schemaMismatch(schema)
	}

	sdk, ok := parseVersion(Version)
	if !ok {
		panic("satdevents: Version does not parse: " + Version)
	}
	switch classify(sdk, node) {
	case compatOK:
		return "", false, nil
	case compatTooOld:
		if !c.allowOldNode {
			return "", false, &Error{
				Kind: KindNodeTooOld,
				Message: fmt.Sprintf("satd node %s is too old for this SDK (%s): two or more "+
					"minor versions behind. Upgrade the node, or opt in with WithAllowOldNode()",
					displayNodeVersion(raw), Version),
				NodeVersion: raw,
			}
		}
	}
	// Once per observed version: a reconnect loop against the same node stays
	// quiet, a node upgraded (or downgraded) in between warns again.
	if c.warned && c.warnedFor == raw {
		return "", false, nil
	}
	c.warned, c.warnedFor = true, raw
	return displayNodeVersion(raw), true, nil
}

func schemaMismatch(node uint32) error {
	return &Error{
		Kind: KindSchemaMismatch,
		Message: fmt.Sprintf("satd node event schema %d does not match this SDK's schema %d",
			node, schemaVersion),
		NodeSchema: node,
	}
}

// authed attaches the configured bearer credential to an outgoing context.
func (c *Client) authed(ctx context.Context) context.Context {
	if c.auth == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", c.auth)
}

// SubscribeOptions are the filter and replay knobs for a [Client.Subscribe]
// firehose. The zero value is a valid "everything, from now" subscription.
type SubscribeOptions struct {
	// Categories is the category bitfield; 0 means all. See [CategoryAll].
	Categories uint32
	// FromCursor is a durable replay anchor. When set, the server replays
	// confirmed history forward from this cursor, then joins live with no gap or
	// duplicate at the boundary.
	FromCursor *Cursor
	// SinceSeq is a forward-only dedup filter: drop events with seq <=
	// SinceSeq. Use it after a brief reconnect within the broadcast window - not
	// for durable replay, which is FromCursor's job.
	//
	// NOTE: this SDK does not surface per-event seq (the wire's EdgeStamp is
	// dropped, matching the Rust SDK), so a value for this can only come from
	// outside the SDK. For ordinary reconnect-without-duplicates, use
	// [Client.ResilientSubscribe], which anchors on FromCursor instead.
	SinceSeq *uint64
	// TweakDustLimit drops [TweakEntry] whose MaxValue is below this floor
	// (satoshis) and flags the block Filtered. Only meaningful with
	// [CategoryTweaks]; nil keeps every tweak.
	TweakDustLimit *uint64
	// TweaksOnly requests the compact tweak form: entries carry only the 33-byte
	// tweak (no txid or max value), the minimal payload a client-side ECDH scan
	// needs. Only meaningful with [CategoryTweaks], and it does not apply to
	// [MempoolTweak] (whose txid is needed for confirm-time dedup).
	TweaksOnly bool
	// MempoolTweaks additionally streams a [MempoolTweak] at each SP-eligible
	// transaction's admission, for mempool-latency detection without uploading a
	// scan key. A modifier on [CategoryTweaks] - the server rejects it if that
	// bit is not set. Ephemeral and best-effort: mempool tweaks are not
	// replayable, so a missed admission is caught at confirmation via
	// [BlockTweaks].
	MempoolTweaks bool
	// TweakOutputs includes each transaction's taproot outputs on every
	// [BlockTweaks] entry, so a match is confirmed against the on-chain output
	// without fetching the block. False keeps the confirmed firehose lean. A
	// modifier on [CategoryTweaks]; the server also rejects it if the node has
	// no block source. A [MempoolTweak] carries its outputs regardless.
	TweakOutputs bool
	// TweakUnspentOnly cuts through spent coins: a [BlockTweaks] entry whose
	// taproot outputs are ALL already spent on the confirmed chain is dropped.
	// A balance scan then never runs ECDH against a coin that is already gone.
	// A surviving entry carries its full taproot output set - spentness decides
	// whether an entry survives, never which outputs it carries, so BIP 352 k
	// enumeration is never truncated.
	//
	// A RESTORE that needs transaction history must leave this false: a payment
	// received and later spent is omitted entirely, so the balance is right and
	// the history is not. Spentness is evaluated when the event is served, so the
	// same historical block can yield fewer entries on a later scan. Dropped
	// entries set the block's Filtered flag. A modifier on [CategoryTweaks]; the
	// server also rejects it if the node has no block source. Never applies to
	// [MempoolTweak].
	TweakUnspentOnly bool
}

func (o SubscribeOptions) toProto() *eventspb.SubscribeRequest {
	req := &eventspb.SubscribeRequest{Categories: o.Categories}
	if o.FromCursor != nil {
		req.FromCursor = o.FromCursor.toProto()
	}
	if o.SinceSeq != nil {
		v := *o.SinceSeq
		req.SinceSeq = &v
	}
	if o.TweakDustLimit != nil {
		v := *o.TweakDustLimit
		req.TweakDustLimit = &v
	}
	// Send each flag only when set, so a default subscription is byte-identical
	// to one built before these knobs existed.
	if o.TweaksOnly {
		t := true
		req.TweaksOnly = &t
	}
	if o.MempoolTweaks {
		t := true
		req.MempoolTweaks = &t
	}
	if o.TweakOutputs {
		t := true
		req.TweakOutputs = &t
	}
	if o.TweakUnspentOnly {
		t := true
		req.TweakUnspentOnly = &t
	}
	return req
}

// Stream is a live stream of typed [Event]s, shared by Subscribe and Watch.
//
// As confirmed events flow, the stream captures their durable [Cursor];
// [Stream.Cursor] returns the latest, which a consumer persists and presents as
// [SubscribeOptions.FromCursor] to resume.
//
// A Stream is NOT safe for concurrent Recv calls - drive it from one goroutine,
// as the underlying gRPC stream requires.
type Stream struct {
	recv       func() (*eventspb.NodeEvent, error)
	lastCursor *Cursor
	// head is the position the stream started from, from the response headers.
	head *Cursor
	// cancel releases the stream's context once Recv has seen the end.
	cancel context.CancelFunc
	// schemaChecked is set once the first event's schema_version was checked.
	schemaChecked bool
}

// Recv returns the next event. It returns [io.EOF] when the server closes the
// stream cleanly, and an [*Error] otherwise.
func (s *Stream) Recv() (Event, error) {
	msg, err := s.recv()
	if err != nil {
		if s.cancel != nil {
			s.cancel()
		}
		if err == io.EOF {
			return nil, io.EOF
		}
		return nil, fromStatus(err)
	}
	// The response header already carried the schema on a node that sends one.
	// This covers a node that predates the header. One event is enough: a node
	// does not change schema mid-stream.
	if !s.schemaChecked {
		s.schemaChecked = true
		if msg.GetSchemaVersion() != schemaVersion {
			if s.cancel != nil {
				s.cancel()
			}
			return nil, schemaMismatch(msg.GetSchemaVersion())
		}
	}
	if c := cursorFromProto(msg.GetCursor()); c != nil {
		s.lastCursor = c
	}
	return decodeEvent(msg), nil
}

// Cursor returns the most recent durable cursor seen on this stream, or nil if
// none has arrived. Persist it to resume after a disconnect.
func (s *Stream) Cursor() *Cursor {
	if s.lastCursor == nil {
		return nil
	}
	c := *s.lastCursor
	return &c
}

// HeadCursor is the position the stream started from, as the node reported it
// when the stream opened: every event after it is delivered on this stream, and
// presenting it as a resume cursor replays what a dropped stream would have
// delivered next. It is the anchor to persist before any confirmed event has
// arrived, when [Stream.Cursor] is still nil. nil when the node sent none (a
// node without a block source, or one older than 0.7.1).
func (s *Stream) HeadCursor() *Cursor {
	if s.head == nil {
		return nil
	}
	c := *s.head
	return &c
}

// Subscribe opens a server-streaming firehose. It requires the
// stream:subscribe capability when the server enforces auth.
//
// The returned [Stream] stops at the first transport error or server close; for
// automatic reconnect, cursor persistence, and lag recovery use
// [Client.ResilientSubscribe].
//
// Cancelling ctx terminates the stream.
// String renders the client without its credentials.
//
// fmt reflects over unexported fields, so `log.Printf("%+v", client)` printed
// the live bearer token into stdout, journald, and any log aggregator behind
// them. The Rust SDK hand-writes Debug for exactly this reason; this is the Go
// counterpart, and TestClientStringDoesNotLeakTheToken pins it.
func (c *Client) String() string {
	if c == nil {
		return "<nil>"
	}
	if c.auth != "" {
		return "satdevents.Client{auth: <redacted>}"
	}
	return "satdevents.Client{auth: none}"
}

// GoString makes %#v redact too, since it otherwise bypasses String.
func (c *Client) GoString() string { return c.String() }

func (c *Client) Subscribe(ctx context.Context, opts SubscribeOptions) (*Stream, error) {
	// A derived context, so a stream refused by the version check below is
	// torn down instead of lingering until the caller's ctx ends.
	ctx, cancel := context.WithCancel(ctx)
	sc, err := c.rpc.Subscribe(c.authed(ctx), opts.toProto())
	if err != nil {
		cancel()
		return nil, fromStatus(err)
	}
	// Wait for the server's response headers before handing the stream back.
	//
	// grpc-go starts a server-streaming call without waiting for the server to
	// accept it, so without this Subscribe returns before the node has
	// registered the subscription - and anything the caller triggers in that
	// window (mining a block, broadcasting a transaction) is simply not on the
	// stream. That silent race is a bad default for an event API: "subscribe,
	// then do the thing" has to work.
	//
	// This also matches the Rust SDK, where awaiting the tonic response waits
	// for headers as a matter of course. The wait is bounded by ctx, and the
	// node flushes headers when it accepts the stream, so it costs one round
	// trip. The headers also carry the node version, checked here.
	md, err := sc.Header()
	if err != nil {
		cancel()
		return nil, fromStatus(err)
	}
	recv, err := c.openCheck(md, sc.Recv)
	if err != nil {
		cancel()
		return nil, err
	}
	return &Stream{recv: recv, cancel: cancel, head: headCursorFromMD(md)}, nil
}

// splitScheme accepts a bare gRPC target or one carrying an http:// or https://
// scheme, returning the target with the scheme removed plus the scheme itself
// ("" when there was none).
//
// gRPC targets are not URLs, and grpc-go picks its transport credentials from
// the dial options rather than from the target - so unlike the Rust client
// there is no way for a scheme-less target to silently downgrade a TLS
// connection to cleartext. What is still worth refusing is an explicit
// http:// alongside TLS options, which [Dial] does.
// redactUserinfo strips a `user:password@` prefix out of a target before it
// goes into an error string. Refusals are normally logged, and a password in a
// URL is a credential too - an error whose whole purpose is to keep a
// credential off the wire must not spill a different one into the log.
func redactUserinfo(target string) string {
	rest := target
	prefix := ""
	if i := strings.Index(target, "://"); i >= 0 {
		prefix = target[:i+3]
		rest = target[i+3:]
	}
	// Userinfo lives in the authority only: everything before the first `/`.
	// Splitting there keeps a later `@` in a path from being mistaken for it.
	authority, path := rest, ""
	if i := strings.Index(rest, "/"); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	i := strings.LastIndex(authority, "@")
	if i < 0 {
		return target
	}
	return prefix + "***@" + authority[i+1:] + path
}

func splitScheme(target string) (endpoint, scheme string, err error) {
	i := strings.Index(target, "://")
	if i < 0 {
		if target == "" {
			return "", "", newError(KindInvalidEndpoint, "target is empty")
		}
		return target, "", nil
	}
	scheme = strings.ToLower(target[:i])
	endpoint = target[i+3:]
	switch scheme {
	case "http", "https":
	default:
		// Anything else is a genuine gRPC target scheme (dns:, unix:,
		// passthrough:) or a typo; hand it back untouched and let grpc-go's
		// resolver registry decide.
		return target, "", nil
	}
	if endpoint == "" {
		return "", "", newError(KindInvalidEndpoint, "target %q has no host", target)
	}
	return endpoint, scheme, nil
}

func transportCredentials(cfg *dialConfig) (credentials.TransportCredentials, error) {
	if !cfg.tlsEnabled {
		return insecure.NewCredentials(), nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.serverName != "" {
		tlsCfg.ServerName = cfg.serverName
	}
	// caPEM != nil means the caller asked to PIN. An empty PEM must therefore
	// fail closed: skipping the block leaves RootCAs nil, which silently falls
	// back to the host's system roots. A zero-byte CA file - a truncated
	// deploy, a secret projected before its content lands, an empty placeholder
	// - would then make the client accept any publicly-trusted certificate for
	// the endpoint's name, and the bearer token and the whole event stream go
	// to whoever holds one.
	if cfg.caPEM != nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.caPEM) {
			return nil, newError(KindInvalidArgument, "no certificate found in the supplied CA PEM")
		}
		tlsCfg.RootCAs = pool
	}
	// Same posture for the client identity: asking for mTLS with two empty PEMs
	// used to dial happily with no client certificate at all, deferring the
	// failure to an opaque handshake rejection on the first RPC - or, against a
	// server with optional client auth, succeeding as an unauthenticated peer.
	if cfg.certPEM != nil || cfg.keyPEM != nil {
		if len(cfg.certPEM) == 0 || len(cfg.keyPEM) == 0 {
			return nil, newError(KindInvalidArgument,
				"WithMTLS needs both a certificate and a private key")
		}
	}
	if len(cfg.certPEM) > 0 || len(cfg.keyPEM) > 0 {
		cert, err := tls.X509KeyPair(cfg.certPEM, cfg.keyPEM)
		if err != nil {
			return nil, wrapError(KindInvalidArgument, err, "client identity: %s", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return credentials.NewTLS(tlsCfg), nil
}

// validHeaderValue reports whether s can be sent as an HTTP/2 header value.
// gRPC metadata is ASCII for a non "-bin" key; a token carrying a control
// character or a non-ASCII byte would be rejected (or, worse, mangled) at the
// transport, so reject it at the call site with a clear error instead.
func validHeaderValue(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
