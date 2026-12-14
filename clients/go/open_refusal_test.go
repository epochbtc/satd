package satdevents

import (
	"context"
	"errors"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/epochbtc/satd/clients/go/eventspb"
)

// refusingServer ends every stream with err before sending anything, so the
// client sees a trailers-only response: empty headers, the status in the
// trailers. That is what a node (or a gateway in front of one) sends when it
// refuses a stream at open.
type refusingServer struct {
	eventspb.UnimplementedNodeEventStreamServer
	err     error
	trailer metadata.MD
}

func (r *refusingServer) refuse(ctx context.Context) error {
	if r.trailer != nil {
		_ = grpc.SetTrailer(ctx, r.trailer)
	}
	return r.err
}

func (r *refusingServer) Subscribe(_ *eventspb.SubscribeRequest, srv eventspb.NodeEventStream_SubscribeServer) error {
	return r.refuse(srv.Context())
}

func (r *refusingServer) Watch(srv eventspb.NodeEventStream_WatchServer) error {
	return r.refuse(srv.Context())
}

// startPlain serves impl with no satd interceptor: no version headers and no
// SendHeader, so a refusal really is trailers-only.
func startPlain(t *testing.T, impl eventspb.NodeEventStreamServer) *Client {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	eventspb.RegisterNodeEventStreamServer(srv, impl)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &Client{conn: conn, rpc: eventspb.NewNodeEventStreamClient(conn)}
}

func TestOpenRefusalIsReportedNotNodeTooOld(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		trailer metadata.MD
		kind    ErrorKind
		code    codes.Code
		retry   bool
	}{
		{"unauthenticated", status.Error(codes.Unauthenticated, "bad token"), nil, KindUnauthenticated, codes.Unauthenticated, false},
		{"permission denied", status.Error(codes.PermissionDenied, "no"), nil, KindPermissionDenied, codes.PermissionDenied, false},
		{"out of range", status.Error(codes.OutOfRange, "cursor too far back"), nil, KindTransport, codes.OutOfRange, false},
		{"resource exhausted with retry-after", status.Error(codes.ResourceExhausted, "slow down"),
			metadata.Pairs("retry-after", "7"), KindQuotaExhausted, codes.ResourceExhausted, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := startPlain(t, &refusingServer{err: tc.err, trailer: tc.trailer})
			check := func(op string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s: no error", op)
				}
				if errors.Is(err, ErrNodeTooOld) {
					t.Fatalf("%s: refusal misreported as node too old: %v", op, err)
				}
				var e *Error
				if !errors.As(err, &e) || e.Kind != tc.kind {
					t.Fatalf("%s: got %v, want kind %v", op, err, tc.kind)
				}
				if e.Status == nil || e.Status.Code() != tc.code {
					t.Fatalf("%s: status %v, want %v", op, e.Status, tc.code)
				}
				if Retryable(err) != tc.retry {
					t.Errorf("%s: Retryable = %v, want %v", op, Retryable(err), tc.retry)
				}
			}
			_, err := client.Subscribe(testCtx(t), SubscribeOptions{})
			check("Subscribe", err)
			_, _, err = client.Watch(testCtx(t))
			check("Watch", err)
		})
	}
}

// TestOpenStreamWithoutVersionHeaderIsStillNodeTooOld: the probe must not turn
// a healthy stream from a node that predates the header into a different error.
func TestOpenStreamWithoutVersionHeaderIsStillNodeTooOld(t *testing.T) {
	if classify(sdkVersion(t), headerlessNode) != compatTooOld {
		t.Skip("this SDK build still accepts a headerless node")
	}
	client := startVersionFake(t, newVersionFake(nodeHeaders{}))
	if _, err := client.Subscribe(testCtx(t), SubscribeOptions{}); !errors.Is(err, ErrNodeTooOld) {
		t.Fatalf("Subscribe: got %v, want ErrNodeTooOld", err)
	}
}
