package minecraft

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/df-mc/go-playfab/v2"
	"github.com/df-mc/go-xsapi/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/sandertv/gophertunnel/minecraft/auth"
	"github.com/sandertv/gophertunnel/minecraft/internal"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/login"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
	"github.com/sandertv/gophertunnel/minecraft/service"
	"golang.org/x/oauth2"
)

// Dialer allows specifying specific settings for connection to a Minecraft server.
// The zero value of Dialer is used for the package level Dial function.
type Dialer struct {
	// ChunkRadius is the view distance asked for when joining (the game's own setting); 0 asks for
	// LoginChunkRadius. The game asks once, so a dialer that knows it should set it here.
	ChunkRadius int32
	// ManualSpawn leaves the end of the loading screen and SetLocalPlayerAsInitialised to
	// Conn.FinishSpawn. The game sends them only once it has loaded the world, after some seconds of
	// PlayerAuthInput; the caller sends those meanwhile. Without it both are sent at once.
	ManualSpawn bool

	// ErrorLog is a log.Logger that errors that occur during packet handling of
	// servers are written to. By default, errors are not logged.
	ErrorLog *slog.Logger

	// HTTPClient is the HTTP client used for outbound HTTP requests needed by the dialer,
	// such as fetching OpenID configuration/JWKs when authentication is enabled.
	// If nil, [http.DefaultClient] is used.
	HTTPClient *http.Client

	// ClientData is the client data used to login to the server with. It includes fields such as the skin,
	// locale and UUIDs unique to the client. If empty, a default is sent produced using defaultClientData().
	ClientData login.ClientData
	// IdentityData is the identity data used to login to the server with. It includes the username, UUID and
	// XUID of the player.
	// The IdentityData object is obtained using Minecraft auth if Email and Password are set. If not, the
	// object provided here is used, or a default one if left empty.
	IdentityData login.IdentityData

	// TokenSource is the source for Microsoft Live Connect tokens. If set to a non-nil oauth2.TokenSource,
	// this field is used to obtain tokens which in turn are used to authenticate to XBOX Live.
	// The minecraft/auth package provides an oauth2.TokenSource implementation (auth.tokenSource) to use
	// device auth to login.
	// If TokenSource is nil, the connection will not use authentication.
	TokenSource oauth2.TokenSource

	// XBLClient is the Xbox Live API Client used during authenticated login. When
	// set, it is used to request Minecraft authentication chain data and, when
	// [Dialer.EnableLegacyAuth] is false and [Dialer.PlayFabClient] is nil, to
	// log in to PlayFab. If nil, [Dialer.TokenSource] is used directly.
	XBLClient *xsapi.Client

	// PlayFabClient is the PlayFab client used to log in to Minecraft network services and request multiplayer
	// tokens when [Dialer.EnableLegacyAuth] is set to false. To log in to Minecraft network services correctly,
	// it must be authenticated with a PlayFab account in the title ID '20CA2' that has Xbox Live account linked.
	// If nil, one is created from [Dialer.XBLClient] or [Dialer.TokenSource] when required for authenticated login.
	//
	// Setting PlayFabClient alone does not enable authenticated login. The dialer still needs [Dialer.XBLClient]
	// or [Dialer.TokenSource] to request the legacy Minecraft chain used to populate trusted identity data.
	PlayFabClient *playfab.Client

	// PacketFunc is called whenever a packet is read from or written to the connection returned when using
	// Dialer.Dial(). It includes packets that are otherwise covered in the connection sequence, such as the
	// Login packet. The function is called with the header of the packet and its raw payload, the address
	// from which the packet originated, and the destination address.
	PacketFunc func(header packet.Header, payload []byte, src, dst net.Addr)

	// DownloadResourcePack is called individually for every texture and behaviour pack sent by the connection when
	// using Dialer.Dial(), and can be used to stop the pack from being downloaded. The function is called with the UUID
	// and version of the resource pack, the number of the current pack being downloaded, and the total amount of packs.
	// The boolean returned determines if the pack will be downloaded or not.
	DownloadResourcePack func(id uuid.UUID, version string, current, total int) bool
	// ResourcePackCache, if set, reuses resource packs downloaded on earlier logins. Misses and errors
	// fall back to a normal download.
	ResourcePackCache ResourcePackCache

	// DisconnectOnUnknownPackets specifies if the connection should disconnect if packets received are not present
	// in the packet pool. If true, such packets lead to the connection being closed immediately.
	// If set to false, the packets will be returned as a packet.Unknown.
	DisconnectOnUnknownPackets bool

	// DisconnectOnInvalidPackets specifies if invalid packets (either too few bytes or too many bytes) should be
	// allowed. If true, such packets lead to the connection being closed immediately. If false,
	// packets with too many bytes will be returned while packets with too few bytes will be skipped.
	DisconnectOnInvalidPackets bool

	// Protocol is the Protocol version used to communicate with the target server. By default, this field is
	// set to the current protocol as implemented in the minecraft/protocol package. Note that packets written
	// to and read from the Conn are always any of those found in the protocol/packet package, as packets
	// are converted from and to this Protocol.
	Protocol Protocol

	// MaxDecompressedLen is the maximum length of a decompressed packet batch to prevent potential exploits.
	// If 0, the default value is 64MB (64 * 1024 * 1024), the vanilla client's limit. Setting this to a
	// negative integer disables the limit.
	MaxDecompressedLen int

	// FlushRate is the rate at which packets sent are flushed. Packets are buffered for a duration up to
	// FlushRate and are compressed/encrypted together to improve compression ratios. The lower this
	// time.Duration, the lower the latency but the less efficient both network and cpu wise.
	// The default FlushRate (when set to 0) is time.Second/20. If FlushRate is set negative, packets
	// will not be flushed automatically. In this case, calling `(*Conn).Flush()` is required after any
	// calls to `(*Conn).Write()` or `(*Conn).WritePacket()` to send the packets over network.
	FlushRate time.Duration

	// EnableClientCache, if set to true, enables the client blob cache for the client. This means that the
	// server will send chunks as blobs, which may be saved by the client so that chunks don't have to be
	// transmitted every time, resulting in less network transmission.
	EnableClientCache bool

	// KeepXBLIdentityData, if set to true, enables passing XUID and title ID to the target server
	// if the authentication token is not set. This is technically not valid and some servers might kick
	// the client when an XUID is present without logging in.
	// For getting this to work with BDS, authentication should be disabled.
	KeepXBLIdentityData bool

	// EnableLegacyAuth, if set to true, will use the legacy authentication behavior
	// (pre-1.21.90) when connecting to the server. This should only be used for outdated
	// servers, as enabling it will cause compatibility issues with updated servers.
	EnableLegacyAuth bool

	// DisablePortFollowing, if set to true, dials respect provided port instead of following the pong port.
	DisablePortFollowing bool

	// ClientLogin is kept for compatibility and has no effect: an online dial logs in the way the 1.26.70
	// Windows client does unless LegacyClientData is set.
	//
	// Deprecated: the client login is the default. Set LegacyClientData for the old login.
	ClientLogin bool

	// LegacyClientData, if set to true, makes an online dial log in the way older gophertunnel versions did:
	// the Mojang chain together with the multiplayer token, Android device data (DeviceOS, GameVersion
	// forced), en_GB, touch input, random DeviceID, ClientRandomID, SelfSignedID and PlayFabID, a blank
	// 64x32 skin and the dialed address as ServerAddress.
	//
	// By default an online dial logs in the way the 1.26.70 Windows client does: AuthenticationType 0 and
	// the multiplayer token only (no chain), and client data with the client's 46 keys in Json::FastWriter
	// form, filled where left empty with: DeviceOS Win32 (8), mouse input (1), GameVersion
	// protocol.CurrentVersion, LanguageCode en_US, DeviceModel "System Product Name ASUS (Unknown)" (a
	// Windows desktop as the client reports it; set your own), a DeviceID, ClientRandomID, SkinID and
	// ProfileHash that stay the same for one account, SelfSignedID, PlatformOnlineID and PlatformOfflineID
	// empty and no PlayFabId, ServerAddress "https://<host>:<port>:<port>", a 64x64 default skin with
	// TrustedSkin and PremiumSkin set, MemoryTier 3, MaxViewDistance 48, GuiScale -1, editor intent 2 and
	// UIProfile, GraphicsMode and PlatformType 0. FilterProfanity is set only when ClientData is left zero.
	// Offline dials are not affected.
	LegacyClientData bool

	// SessionNonce is the nonce the host of a world assigned to this client in its multiplayer session
	// (the session's custom.nonces entry for the client's XUID). A world joined through its session (a
	// NetherNet dial by the host's NetherNet or messaging ID) is sent with ServerAddress ":0" and this
	// value as the client data's Nonce, as the client does for a Friends-tab or invite join. It is not
	// used for dials by address, and ClientData.Nonce, if set, takes precedence.
	SessionNonce string
}

// Dial dials a Minecraft connection to the address passed over the network passed. The network is typically
// "raknet". A Conn is returned which may be used to receive packets from and send packets to.
//
// A zero value of a Dialer struct is used to initiate the connection. A custom Dialer may be used to specify
// additional behaviour.
func Dial(network, address string) (*Conn, error) {
	var d Dialer
	return d.Dial(network, address)
}

// DialTimeout dials a Minecraft connection to the address passed over the network passed. The network is
// typically "raknet". A Conn is returned which may be used to receive packets from and send packets to.
// If a connection is not established before the timeout ends, DialTimeout returns an error.
// DialTimeout uses a zero value of Dialer to initiate the connection.
func DialTimeout(network, address string, timeout time.Duration) (*Conn, error) {
	var d Dialer
	return d.DialTimeout(network, address, timeout)
}

// DialContext dials a Minecraft connection to the address passed over the network passed. The network is
// typically "raknet". A Conn is returned which may be used to receive packets from and send packets to.
// If a connection is not established before the context passed is cancelled, DialContext returns an error.
// DialContext uses a zero value of Dialer to initiate the connection.
func DialContext(ctx context.Context, network, address string) (*Conn, error) {
	var d Dialer
	return d.DialContext(ctx, network, address)
}

// Dial dials a Minecraft connection to the address passed over the network passed. The network is typically
// "raknet". A Conn is returned which may be used to receive packets from and send packets to.
func (d Dialer) Dial(network, address string) (*Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*30)
	defer cancel()
	return d.DialContext(ctx, network, address)
}

// DialTimeout dials a Minecraft connection to the address passed over the network passed. The network is
// typically "raknet". A Conn is returned which may be used to receive packets from and send packets to.
// If a connection is not established before the timeout ends, DialTimeout returns an error.
func (d Dialer) DialTimeout(network, address string, timeout time.Duration) (*Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return d.DialContext(ctx, network, address)
}

// DialContextNetwork dials a Minecraft connection to the address passed over the Network implementation
// passed. The network is typically [RakNet]. A Conn is returned which may be used to receive packets from
// and send packets to. If a connection is not established before the context passed is cancelled,
// DialContextNetwork returns an error.
func (d Dialer) DialContextNetwork(ctx context.Context, network Network, address string) (conn *Conn, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if d.ErrorLog == nil {
		d.ErrorLog = slog.New(internal.DiscardHandler{})
	}
	d.ErrorLog = d.ErrorLog.With("src", "dialer")
	if d.Protocol == nil {
		d.Protocol = DefaultProtocol
	}
	if d.FlushRate == 0 {
		d.FlushRate = time.Second / 20
	}
	if d.HTTPClient == nil {
		d.HTTPClient = http.DefaultClient
	}

	key, err := ecdsa.GenerateKey(elliptic.P384(), cryptorand.Reader)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("generating ECDSA key: %w", err)}
	}
	var (
		chainData, token string
		verifier         *oidc.IDTokenVerifier
	)
	if d.PlayFabClient != nil && d.TokenSource == nil && d.XBLClient == nil {
		return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: errors.New("PlayFabClient requires XBLClient or TokenSource for authenticated login")}
	}
	if d.TokenSource != nil || d.XBLClient != nil {
		// The age group Xbox Live gives for the account goes into the login, as the game does.
		var ageRange func() string
		ctx, d.HTTPClient, ageRange = auth.RecordAgeRange(ctx, d.HTTPClient)
		if d.XBLClient == nil {
			x, ok := d.TokenSource.(xsapi.TokenSource)
			if !ok {
				x = auth.ContextSession(ctx, d.TokenSource)
			}
			d.XBLClient, err = xsapi.ClientConfig{
				HTTPClient: d.HTTPClient,
				RTAMode:    xsapi.RTADisabled,
			}.New(ctx, x)
			if err != nil {
				return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("login to xbox live: %w", err)}
			}
			defer d.XBLClient.Close()
		}
		if !d.EnableLegacyAuth {
			e, err := authEnv(ctx)
			if err != nil {
				return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("request authorization environment: %w", err)}
			}
			verifier, err = e.VerifierContext(ctx)
			if err != nil {
				return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("create OIDC verifier: %w", err)}
			}

			m, ok := d.TokenSource.(MultiplayerTokenSource)
			if !ok {
				// If a MultiplayerTokenSource was not provided, log in to PlayFab
				// account and use a default implementation instead.
				if d.PlayFabClient == nil {
					client, err := playfab.LoginWithXbox(ctx, e.PlayFabTitleID, d.XBLClient, playfab.ClientConfig{
						HTTPClient:    d.HTTPClient,
						CreateAccount: true,
					})
					if err != nil {
						return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("login to playfab: %w", err)}
					}
					defer client.Close()

					d.PlayFabClient = client
				}
				m = &multiplayerTokenSource{src: e.TokenSource(d.PlayFabClient, service.TokenConfig{User: service.UserConfig{AgeRange: ageRange()}}), env: e}
			}
			token, err = m.MultiplayerToken(ctx, &key.PublicKey)
			if err != nil {
				return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: err}
			}
		}
		if !d.LegacyClientData && token != "" {
			identityData, err := login.TokenIdentityData(token)
			if err != nil {
				return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: err}
			}
			d.IdentityData = identityData
		} else {
			chainData, err = auth.RequestMinecraftChain(ctx, d.XBLClient, key)
			if err != nil {
				return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("request Minecraft auth chain: %w", err)}
			}
			identityData, err := readChainIdentityData([]byte(chainData))
			if err != nil {
				return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: err}
			}
			d.IdentityData = identityData
		}
	}

	if !d.DisablePortFollowing {
		if pong, err := network.PingContext(ctx, address); err == nil {
			address = addressWithPongPort(pong, address)
		}
	}

	var netConn net.Conn
	if i, ok := network.(identityDialer); ok {
		netConn, err = i.DialContextIdentity(ctx, address, token, key)
	} else {
		netConn, err = network.DialContext(ctx, address)
	}
	if err != nil {
		return nil, err
	}

	conn = newConn(netConn, key, d.ErrorLog, d.Protocol, d.FlushRate, false)
	defer func(c *Conn) {
		if err != nil {
			c.closeTransport(err)
		}
	}(conn)
	conn.pool = conn.proto.Packets(false)
	conn.identityData = d.IdentityData
	conn.clientData = d.ClientData
	conn.packetFunc = d.PacketFunc
	conn.downloadResourcePack = d.DownloadResourcePack
	conn.resourcePackCache = d.ResourcePackCache
	conn.cacheEnabled = d.EnableClientCache
	conn.chunkRadius, conn.manualSpawn = d.ChunkRadius, d.ManualSpawn
	conn.disconnectOnInvalidPacket = d.DisconnectOnInvalidPackets
	conn.disconnectOnUnknownPacket = d.DisconnectOnUnknownPackets
	conn.maxDecompressedLen = cmp.Or(d.MaxDecompressedLen, packet.DefaultClientMaxDecompressedLen)

	defaultIdentityData(&conn.identityData)
	clientLogin := !d.LegacyClientData && token != "" && chainData == ""
	if clientLogin {
		if login := loginServerAddress(network, address); login == ":0" && conn.clientData.Nonce == "" {
			conn.clientData.Nonce = d.SessionNonce
		}
		defaultVanillaClientData(loginServerAddress(network, address), conn.identityData.DisplayName, &conn.clientData, conn.identityData)
	} else {
		defaultClientData(loginServerAddress(network, address), conn.identityData.DisplayName, &conn.clientData, conn.identityData, false)
	}
	if clientLogin {
		// A real client fills platform-consistent fields and answers NetworkStackLatency pings.
		conn.clientData.FillPlatformDefaults()
		conn.respondNetworkStackLatency = true
	}

	var request []byte
	if clientLogin {
		request = login.EncodeToken(conn.clientData, key, token)
		identityData, _, _, _ := login.Parse(request, verifier)
		conn.identityData = identityData
	} else if chainData == "" && token == "" {
		// We haven't logged into the user's XBL account. We create a login request with only one token
		// holding the identity data set in the Dialer after making sure we clear data from the identity data
		// that is only present when logged in.
		if !d.KeepXBLIdentityData {
			clearXBLIdentityData(&conn.identityData)
		}
		request = login.EncodeOffline(conn.identityData, conn.clientData, key, d.EnableLegacyAuth)
	} else {
		// We login as an Android device and this will show up in the 'titleId' field in the JWT chain, which
		// we can't edit. We just enforce Android data for logging in.
		setAndroidData(&conn.clientData)

		request = login.Encode(chainData, conn.clientData, key, token, d.EnableLegacyAuth)
		identityData, _, _, _ := login.Parse(request, verifier)
		// If we got the identity data from Minecraft auth, we need to make sure we set it in the Conn too, as
		// we are not aware of the identity data ourselves yet.
		conn.identityData = identityData
	}

	readyForLogin, connected := make(chan struct{}, 1), make(chan struct{}, 1)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go listenConn(conn, readyForLogin, connected, cancel)

	conn.expect(packet.IDNetworkSettings, packet.IDPlayStatus)
	if err := conn.WritePacket(&packet.RequestNetworkSettings{ClientProtocol: d.Protocol.ID()}); err != nil {
		return nil, conn.wrap(fmt.Errorf("send request network settings: %w", err), "dial")
	}
	_ = conn.Flush()

	select {
	case <-ctx.Done():
		return nil, conn.wrap(context.Cause(ctx), "dial")
	case <-conn.ctx.Done():
		return nil, conn.closeErr("dial")
	case <-readyForLogin:
		// We've received our network settings, so we can now send our login request.
		// ResourcePacksInfo is expected too: servers without encryption skip the handshake and some send it
		// before PlayStatus(LoginSuccess).
		conn.expect(packet.IDServerToClientHandshake, packet.IDPlayStatus, packet.IDResourcePacksInfo)
		if err := conn.WritePacket(&packet.Login{ConnectionRequest: request, ClientProtocol: d.Protocol.ID()}); err != nil {
			return nil, conn.wrap(fmt.Errorf("send login: %w", err), "dial")
		}
		_ = conn.Flush()

		select {
		case <-ctx.Done():
			return nil, conn.wrap(context.Cause(ctx), "dial")
		case <-conn.ctx.Done():
			return nil, conn.closeErr("dial")
		case <-connected:
			// We've connected successfully. We return the connection and no error.
			return conn, nil
		}
	}
}

// DialContext dials a Minecraft connection to the address passed over the network passed. The network is
// typically "raknet". A Conn is returned which may be used to receive packets from and send packets to.
// If a connection is not established before the context passed is cancelled, DialContext returns an error.
func (d Dialer) DialContext(ctx context.Context, network, address string) (conn *Conn, err error) {
	if d.ErrorLog == nil {
		d.ErrorLog = slog.New(internal.DiscardHandler{})
	}
	d.ErrorLog = d.ErrorLog.With("src", "dialer")
	n, ok := networkByID(network, d.ErrorLog)
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("dial: no network under id %v", network)}
	}
	return d.DialContextNetwork(ctx, n, address)
}

// readChainIdentityData reads a login.IdentityData from the Mojang chain
// obtained through authentication.
func readChainIdentityData(chainData []byte) (login.IdentityData, error) {
	chain := struct{ Chain []string }{}
	if err := json.Unmarshal(chainData, &chain); err != nil {
		return login.IdentityData{}, fmt.Errorf("read chain: read json: %w", err)
	}
	data := chain.Chain[1]
	claims := struct {
		ExtraData login.IdentityData `json:"extraData"`
	}{}
	tok, err := jwt.ParseSigned(data, []jose.SignatureAlgorithm{jose.ES384})
	if err != nil {
		return login.IdentityData{}, fmt.Errorf("read chain: parse jwt: %w", err)
	}
	if err := tok.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return login.IdentityData{}, fmt.Errorf("read chain: read claims: %w", err)
	}
	if claims.ExtraData.Identity == "" {
		return login.IdentityData{}, fmt.Errorf("read chain: no extra data found")
	}
	return claims.ExtraData, nil
}

// listenConn listens on the connection until it is closed on another goroutine. The channel passed will
// receive a value once the connection is logged in.
func listenConn(conn *Conn, readyForLogin, connected chan struct{}, cancel context.CancelCauseFunc) {
	defer func() {
		_ = conn.Close()
	}()
	// A panic while handling a packet ends this connection, not the process: a client inside another program,
	// such as a server plugin, must not take it down with it.
	defer func() {
		if r := recover(); r != nil {
			conn.log.Error(fmt.Sprintf("panic in connection read loop: %v %s", r, debug.Stack()))
			cancel(fmt.Errorf("panic: %v", r))
		}
	}()
	cancelContext := true
	for {
		// We finally arrived at the packet decoding loop. We constantly decode packets that arrive
		// and push them to the Conn so that they may be processed.
		receiveErr := false
		if err := conn.dec.DecodeFunc(func(data []byte) error {
			loggedInBefore, readyToLoginBefore := conn.loggedIn, conn.readyToLogin
			if err := conn.receive(data); err != nil {
				receiveErr = true
				return err
			}
			if !readyToLoginBefore && conn.readyToLogin {
				// This is the signal that the connection is ready to login, so we put a value in the channel so that
				// it may be detected.
				readyForLogin <- struct{}{}
			}
			if !loggedInBefore && conn.loggedIn {
				// This is the signal that the connection was considered logged in, so we put a value in the channel so
				// that it may be detected.
				cancelContext = false
				connected <- struct{}{}
			}
			return nil
		}); err != nil {
			if receiveErr || !errors.Is(err, net.ErrClosed) {
				if cancelContext {
					cancel(err)
				} else {
					conn.log.Error(err.Error())
				}
			}
			return
		}
	}
}

// skinResourcePatch is the default skin's resource patch, laid out as the game writes it
// (Json::StyledWriter). It is a literal so that a checkout's line endings cannot change it.
var skinResourcePatch = []byte("{\n   \"geometry\" : {\n      \"default\" : \"geometry.humanoid.custom\"\n   }\n}\n")

//go:embed skin_geometry.json
var skinGeometry []byte

// serverAddress returns the address in the form clients report it in their login request. For
// networks addressed by a URL, such as NetherNet, clients repeat the port of the address after
// it: 'https://<host>:<port>:<port>'.
func serverAddress(address string) string {
	if !strings.Contains(address, "://") {
		return address
	}
	u, err := url.Parse(address)
	if err != nil || u.Port() == "" {
		return address
	}
	return address + ":" + u.Port()
}

// loginServerAddress is the ServerAddress a client sends when it dials address over network. A world
// joined over NetherNet from the Friends tab or an invite is dialed by its host's NetherNet or messaging
// ID, which is not an address: the game sends ":0" for it (measured with 1.26.60 clients joining from
// the Friends tab and from an invite), and servers that validate the login (net.ResolveUDPAddr)
// refuse the ID. An address with a scheme, such as the https:// address
// of a NetherNet server, is sent as it is, and so is every address on other networks.
func loginServerAddress(network Network, address string) string {
	if _, ok := network.(NetherNet); ok && !strings.Contains(address, "://") {
		return ":0"
	}
	return address
}

// defaultClientData edits the ClientData passed to have defaults set to all fields that were left unchanged.
func defaultClientData(address, username string, d *login.ClientData, identity login.IdentityData, vanilla bool) {
	d.ServerAddress = serverAddress(address)
	d.ThirdPartyName = username
	if d.DeviceOS == 0 {
		d.DeviceOS = protocol.DeviceAndroid
	}
	if d.DefaultInputMode == 0 {
		d.DefaultInputMode = packet.InputModeTouch
	}
	if d.CurrentInputMode == 0 {
		d.CurrentInputMode = packet.InputModeTouch
	}
	if d.GameVersion == "" {
		d.GameVersion = protocol.CurrentVersion
	}
	// Device identifiers a real client keeps stable across sessions are derived deterministically
	// from the identity when vanilla; otherwise they are random as in older gophertunnel.
	seed := identitySeed(identity, username)
	stableDeviceID, stableClientRandomID, stableSelfSignedID := d.StableClientValues(seed)
	if d.ClientRandomID == 0 {
		if vanilla {
			d.ClientRandomID = stableClientRandomID
		} else {
			d.ClientRandomID = rand.Int63()
		}
	}
	if d.DeviceID == "" {
		if vanilla {
			d.DeviceID = stableDeviceID
		} else {
			d.DeviceID = d.ExpectedDeviceIDFormat().Generate()
		}
	}
	if d.LanguageCode == "" {
		d.LanguageCode = "en_GB"
	}
	// Real clients send PlayFabID empty in client data; only the legacy path invents one.
	if d.PlayFabID == "" && !vanilla {
		id := make([]byte, 8)
		_, _ = cryptorand.Read(id)
		d.PlayFabID = hex.EncodeToString(id)
	}

	if d.AnimatedImageData == nil {
		d.AnimatedImageData = make([]login.SkinAnimation, 0)
	}
	if d.PersonaPieces == nil {
		d.PersonaPieces = make([]login.PersonaPiece, 0)
	}
	if d.PieceTintColours == nil {
		d.PieceTintColours = make([]login.PersonaPieceTintColour, 0)
	}
	if d.SelfSignedID == "" {
		if vanilla {
			d.SelfSignedID = stableSelfSignedID
		} else {
			d.SelfSignedID = uuid.New().String()
		}
	}
	if d.SkinID == "" {
		d.SkinID = uuid.New().String()
	}
	if d.SkinData == "" {
		d.SkinData = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0, 0, 0, 255}, 32*64))
		d.SkinImageHeight = 32
		d.SkinImageWidth = 64
	}
	if d.SkinResourcePatch == "" {
		d.SkinResourcePatch = base64.StdEncoding.EncodeToString(skinResourcePatch)
	}
	if d.SkinGeometry == "" {
		d.SkinGeometry = base64.StdEncoding.EncodeToString(skinGeometry)
	}
	if d.SkinGeometryVersion == "" {
		d.SkinGeometryVersion = base64.StdEncoding.EncodeToString([]byte("0.0.0"))
	}
}

// DefaultDeviceModel is the DeviceModel an online dial sends when ClientData leaves it empty: a Windows
// desktop as the client reports it ("<model> <manufacturer> (<chassis>)").
const DefaultDeviceModel = "System Product Name ASUS (Unknown)"

// vanillaServerAddress returns the ServerAddress the 1.26.70 client writes for address: the address as
// a URL with its port repeated, 'https://<host>:<port>:<port>', for RakNet and NetherNet joins alike.
// The ":0" of a Friends-tab NetherNet join is kept.
func vanillaServerAddress(address string) string {
	if address == ":0" {
		return address
	}
	if strings.Contains(address, "://") {
		return serverAddress(address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return address
	}
	return "https://" + net.JoinHostPort(host, port) + ":" + port
}

// defaultVanillaClientData fills the fields of d left empty the way the 1.26.70 Windows client sends
// them (see Dialer.LegacyClientData).
func defaultVanillaClientData(address, username string, d *login.ClientData, identity login.IdentityData) {
	// The session nonce does not count as a value set by the caller.
	rest := *d
	rest.Nonce = ""
	untouched := reflect.ValueOf(rest).IsZero()
	if d.ServerAddress == "" {
		d.ServerAddress = vanillaServerAddress(address)
	}
	if d.ThirdPartyName == "" {
		d.ThirdPartyName = username
	}
	if d.DeviceOS == 0 {
		d.DeviceOS = protocol.DeviceWin32
	}
	if d.DefaultInputMode == 0 {
		d.DefaultInputMode = packet.InputModeMouse
	}
	if d.CurrentInputMode == 0 {
		d.CurrentInputMode = packet.InputModeMouse
	}
	if d.GameVersion == "" {
		d.GameVersion = protocol.CurrentVersion
	}
	if d.LanguageCode == "" {
		d.LanguageCode = "en_US"
	}
	if d.DeviceModel == "" {
		d.DeviceModel = DefaultDeviceModel
	}
	if untouched {
		d.FilterProfanity = true
	}
	seed := identitySeed(identity, username)
	deviceID, clientRandomID, _ := d.StableClientValues(seed)
	if d.ClientRandomID == 0 {
		d.ClientRandomID = clientRandomID
	}
	if d.DeviceID == "" {
		d.DeviceID = deviceID
	}
	if d.AnimatedImageData == nil {
		d.AnimatedImageData = make([]login.SkinAnimation, 0)
	}
	if d.PersonaPieces == nil {
		d.PersonaPieces = make([]login.PersonaPiece, 0)
	}
	if d.PieceTintColours == nil {
		d.PieceTintColours = make([]login.PersonaPieceTintColour, 0)
	}
	if d.SkinData == "" {
		d.SkinData = base64.StdEncoding.EncodeToString(defaultSkin())
		d.SkinImageHeight, d.SkinImageWidth = 64, 64
		d.PremiumSkin = true
	}
	if d.SkinID == "" {
		// The client sends a skin's pack-relative id: '<uuid>.<index>'.
		sum := sha256.Sum256([]byte(d.SkinData))
		id, _ := uuid.FromBytes(sum[:16])
		d.SkinID = id.String() + ".0"
	}
	if d.SkinResourcePatch == "" {
		d.SkinResourcePatch = base64.StdEncoding.EncodeToString(skinResourcePatch)
	}
	if d.SkinGeometry == "" {
		d.SkinGeometry = base64.StdEncoding.EncodeToString(skinGeometry)
	}
	if d.SkinGeometryVersion == "" {
		d.SkinGeometryVersion = base64.StdEncoding.EncodeToString([]byte("0.0.0"))
	}
	if d.ProfileHash == "" {
		// A base64 SHA-256, as the client sends it.
		sum := sha256.Sum256(append(append([]byte(d.SkinID), 0), seed...))
		d.ProfileHash = base64.StdEncoding.EncodeToString(sum[:])
	}
	d.TrustedSkin = true
}

// defaultSkin returns the RGBA data of the 64x64 skin sent when ClientData has none: a plain
// Steve-coloured skin with every first-layer face filled and the second layer transparent.
func defaultSkin() []byte {
	const w = 64
	img := make([]byte, w*w*4)
	fill := func(x0, y0, x1, y1 int, c [4]byte) {
		for y := y0; y < y1; y++ {
			for x := x0; x < x1; x++ {
				copy(img[(y*w+x)*4:], c[:])
			}
		}
	}
	skin, shirt, trousers := [4]byte{0xb4, 0x84, 0x6d, 0xff}, [4]byte{0x00, 0xaf, 0xaf, 0xff}, [4]byte{0x3f, 0x3f, 0x9f, 0xff}
	fill(0, 0, 32, 16, skin)       // head
	fill(16, 16, 40, 32, shirt)    // body
	fill(40, 16, 56, 32, skin)     // right arm
	fill(32, 48, 48, 64, skin)     // left arm
	fill(0, 16, 16, 32, trousers)  // right leg
	fill(16, 48, 32, 64, trousers) // left leg
	return img
}

// setAndroidData ensures the login.ClientData passed matches settings you would see on an Android device.
func setAndroidData(data *login.ClientData) {
	data.DeviceOS = protocol.DeviceAndroid
	data.GameVersion = protocol.CurrentVersion
}

// clearXBLIdentityData clears data from the login.IdentityData that is only set when a player is logged into
// XBOX Live.
func clearXBLIdentityData(data *login.IdentityData) {
	data.XUID = ""
	data.TitleID = ""
}

// defaultIdentityData edits the IdentityData passed to have defaults set to all fields that were left
// unchanged.
func defaultIdentityData(data *login.IdentityData) {
	if data.Identity == "" {
		data.Identity = uuid.New().String()
	}
	if data.DisplayName == "" {
		data.DisplayName = "Steve"
	}
}

// splitPong splits the pong data passed by ;, taking into account escaping these.
func splitPong(s string) []string {
	var runes []rune
	var tokens []string
	inEscape := false
	for _, r := range s {
		switch {
		case r == '\\':
			inEscape = true
		case r == ';':
			tokens = append(tokens, string(runes))
			runes = runes[:0]
		case inEscape:
			inEscape = false
			fallthrough
		default:
			runes = append(runes, r)
		}
	}
	return append(tokens, string(runes))
}

// addressWithPongPort parses the redirect IPv4 port from the pong and returns the address passed with the port
// found if present, or the original address if not.
func addressWithPongPort(pong []byte, address string) string {
	frag := splitPong(string(pong))
	if len(frag) > 10 {
		portStr := frag[10]
		port, err := strconv.Atoi(portStr)
		// Vanilla (realms, in particular) will sometimes send port 19132 when you ping a port that isn't 19132 already,
		// but we should ignore that.
		if err != nil || port == 19132 {
			return address
		}
		// Remove the port from the address.
		addressParts := strings.Split(address, ":")
		address = strings.Join(strings.Split(address, ":")[:len(addressParts)-1], ":")
		return address + ":" + portStr
	}
	return address
}

// identitySeed returns a stable per-identity seed for deriving device identifiers that persist across
// reconnects: the XUID if present, else the identity UUID, else the username.
func identitySeed(id login.IdentityData, username string) []byte {
	switch {
	case id.XUID != "":
		return []byte("xuid:" + id.XUID)
	case id.Identity != "":
		return []byte("identity:" + id.Identity)
	default:
		return []byte("name:" + username)
	}
}
