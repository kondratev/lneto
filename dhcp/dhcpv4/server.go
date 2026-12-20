package dhcpv4

import (
	"encoding/binary"
	"errors"
	"sync/atomic"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/ipv4"
)

var (
	errOptionNotFit    = errors.New("DHCPv4: options dont fit")
	errPoolExhausted   = errors.New("dhcpv4 server: address pool exhausted")
	errUnknownClient   = errors.New("dhcpv4 server: request for non existing client")
	errUnexpectedXID   = errors.New("dhcpv4 server: unexpected XID for client")
	errUnexpectedState = errors.New("dhcpv4 server: request in unexpected state")
	errUnhandledMsg    = errors.New("dhcpv4 server: unhandled message type")
)

type Server struct {
	connID       atomic.Uint32
	nextAddr     [4]byte
	subnet       ipv4.Prefix
	hosts        []serverEntry
	maxClients   int
	vld          lneto.Validator
	pending      int
	leaseSeconds uint32
	port         uint16
	siaddr       [4]byte
	gwaddr       [4]byte
	dns          [4]byte
}

// ServerConfig contains configuration parameters for [Server.Configure].
type ServerConfig struct {
	// ServerAddr is the DHCP server's own IPv4 address.
	ServerAddr [4]byte
	// Gateway advertised to clients as default router. Zero value omits the option.
	Gateway [4]byte
	// DNS server address advertised to clients. Zero value omits the option.
	DNS [4]byte
	// Subnet defines the network prefix for address allocation and subnet mask responses.
	Subnet ipv4.Prefix
	// LeaseSeconds is the lease duration. Zero defaults to 3600.
	LeaseSeconds uint32
	// Port is the server listening port. Zero defaults to DefaultServerPort.
	Port uint16
	// MaxClients limits simultaneous tracked clients. Zero allows unlimited
	// clients with a dynamically growing host table. Positive values preallocate
	// fixed capacity and reject new clients once full.
	MaxClients int
}

type serverEntry struct {
	clientID [36]byte
	xid      uint32
	addr     [4]byte
	hwaddr   [6]byte
	// Possible states:
	//  - 0: No entry/uninitialized
	//  - Init: Server received discover, pending Offer sent out.
	//  - Selecting: Server sent out offer, request not received.
	//  - Requesting: Request received, pending Ack sent out.
	//  - Bound: Ack sent out, no more pending data to be sent.
	state ClientState
}

type serverRequestOptions struct {
	msgType     MessageType
	clientID    [36]byte
	clientIDLen uint8
	reqAddr     []byte
}

// Configure resets and configures the server with the given configuration.
// The connection ID is incremented on each call to invalidate existing connections.
func (sv *Server) Configure(cfg ServerConfig) error {
	if !cfg.Subnet.IsValid() {
		return errors.New("dhcpv4 server: invalid subnet")
	} else if !cfg.Subnet.Contains(cfg.ServerAddr) {
		return errors.New("dhcpv4 server: server address outside subnet")
	} else if cfg.MaxClients < 0 {
		return errors.New("dhcpv4 server: invalid MaxClients")
	}
	hosts := sv.hosts[:0]
	if cfg.MaxClients > cap(hosts) {
		hosts = make([]serverEntry, 0, cfg.MaxClients)
	}
	port := cfg.Port
	if port == 0 {
		port = DefaultServerPort
	}
	lease := cfg.LeaseSeconds
	if lease == 0 {
		lease = 3600
	}
	connID := sv.connID.Load()
	*sv = Server{
		siaddr:       cfg.ServerAddr,
		gwaddr:       cfg.Gateway,
		dns:          cfg.DNS,
		subnet:       cfg.Subnet,
		port:         port,
		leaseSeconds: lease,
		nextAddr:     cfg.Subnet.Next(cfg.ServerAddr),
		hosts:        hosts,
		maxClients:   cfg.MaxClients,
	}
	sv.connID.Store(connID + 1)
	return nil
}

func (sv *Server) ConnectionID() *atomic.Uint32 { return &sv.connID }
func (sv *Server) Protocol() uint64             { return uint64(lneto.IPProtoUDP) }
func (sv *Server) LocalPort() uint16            { return sv.port }

//go:noinline
func parseServerOptions(dfrm Frame, out *serverRequestOptions) error {
	opts := dfrm.RawData()[OptionsOffset:]
	for ptr := 0; ptr+1 < len(opts); {
		optnum := OptNum(opts[ptr])
		if optnum == OptEnd {
			break
		} else if optnum == OptWordAligned {
			ptr++
			continue
		}
		optlen := int(opts[ptr+1])
		if ptr+2+optlen > len(opts) {
			return lneto.ErrInvalidLengthField
		}
		data := opts[ptr+2 : ptr+2+optlen]
		switch optnum {
		case OptMessageType:
			if len(data) == 1 {
				out.msgType = MessageType(data[0])
			}
		case OptClientIdentifier:
			if len(data) <= len(out.clientID) {
				copy(out.clientID[:], data)
				out.clientIDLen = uint8(len(data))
			}
		case OptRequestedIPaddress:
			if len(data) == 4 {
				out.reqAddr = data
			}
		case OptParameterRequestList:
			if len(data) > 36 {
				return errors.New("too many request options")
			}
		}
		ptr += optlen + 2
	}
	return nil
}

func (sv *Server) Demux(carrierData []byte, frameOffset int) error {
	dfrm, err := NewFrame(carrierData[frameOffset:])
	if err != nil {
		return err
	}
	dfrm.ValidateSize(&sv.vld)
	if sv.vld.HasError() {
		return sv.vld.ErrPop()
	}
	var parsed serverRequestOptions
	if err := parseServerOptions(dfrm, &parsed); err != nil {
		return err
	}
	var clientID [36]byte
	if !sv.resolveRequestClient(dfrm, &parsed, &clientID) {
		return errUnknownClient
	}
	return sv.handleRequest(dfrm, parsed.msgType, &clientID, parsed.reqAddr)
}

//go:noinline
func (sv *Server) resolveRequestClient(dfrm Frame, parsed *serverRequestOptions, key *[36]byte) bool {
	if parsed.clientIDLen != 0 {
		copy(key[:], parsed.clientID[:parsed.clientIDLen])
		if sv.getClient(key) != nil {
			return true
		}
		return parsed.msgType == MsgDiscover
	}
	copy(key[:], dfrm.CHAddrAs6()[:])
	if sv.getClient(key) != nil {
		return true
	}
	ciaddr := *dfrm.CIAddr()
	if ciaddr != ([4]byte{}) && sv.getClientByIP(&ciaddr, key) != nil {
		return true
	}
	return parsed.msgType == MsgDiscover
}

//go:noinline
func (sv *Server) handleRequest(dfrm Frame, msgType MessageType, key *[36]byte, reqAddr []byte) error {
	entry := sv.getClient(key)
	switch msgType {
	case MsgDiscover:
		if entry != nil && (entry.state == StateInit || entry.state == StateRequesting) {
			sv.pending--
		}
		if entry == nil {
			entry = sv.addHost(key)
			if entry == nil {
				return errPoolExhausted
			}
			addr, ok := sv.allocAddr(reqAddr)
			if !ok {
				return errPoolExhausted
			}
			entry.addr = addr
		}
		entry.state = StateInit
		entry.xid = dfrm.XID()
		entry.hwaddr = *dfrm.CHAddrAs6()
		sv.pending++
	case MsgRequest:
		if entry == nil {
			return errUnknownClient
		} else if dfrm.XID() != entry.xid {
			return errUnexpectedXID
		} else if entry.state != StateSelecting && entry.state != StateRequesting {
			return errUnexpectedState
		}
		if entry.state == StateSelecting {
			entry.state = StateRequesting
			sv.pending++
		}
	case MsgRelease:
		if entry != nil {
			if entry.state == StateInit || entry.state == StateRequesting {
				sv.pending--
			}
			sv.deleteHost(key)
		}
	default:
		return errUnhandledMsg
	}
	return nil
}

func (sv *Server) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	dfrm, err := NewFrame(carrierData[offsetToFrame:])
	if err != nil {
		return 0, err
	}
	optBuf := dfrm.OptionsPayload()
	if len(optBuf) < 255 {
		return 0, errOptionNotFit
	}
	if sv.pending == 0 {
		return 0, nil
	}
	entry := sv.selectPendingHost()
	if entry == nil {
		return 0, nil
	}
	nopt := encodeReplyOptions(sv, entry, optBuf)
	if err := sv.fillReplyHeader(entry, dfrm, carrierData, offsetToIP); err != nil {
		return 0, err
	}
	if entry.state == StateInit {
		entry.state = StateSelecting
	} else {
		entry.state = StateBound
	}
	sv.pending--
	return OptionsOffset + nopt, nil
}

//go:noinline
func (sv *Server) selectPendingHost() *serverEntry {
	for i := range len(sv.hosts) {
		entry := &sv.hosts[i]
		if entry.state == StateInit || entry.state == StateRequesting {
			return entry
		}
	}
	return nil
}

func writeReplyOption(dst []byte, opt OptNum, data []byte) int {
	dst[0] = byte(opt)
	dst[1] = byte(len(data))
	copy(dst[2:], data)
	return 2 + len(data)
}

//go:noinline
func encodeReplyOptions(sv *Server, entry *serverEntry, optBuf []byte) int {
	nopt := 0
	var msg byte
	if entry.state == StateInit {
		msg = byte(MsgOffer)
	} else {
		msg = byte(MsgAck)
	}
	nopt += writeReplyOption(optBuf[nopt:], OptMessageType, []byte{msg})
	nopt += writeReplyOption(optBuf[nopt:], OptServerIdentification, sv.siaddr[:])
	if sv.gwaddr != [4]byte{} {
		nopt += writeReplyOption(optBuf[nopt:], OptRouter, sv.gwaddr[:])
	}
	if sv.subnet.IsValid() {
		var maskBuf [4]byte
		mask := ^uint32(0) << (32 - uint(sv.subnet.Bits()))
		binary.BigEndian.PutUint32(maskBuf[:], mask)
		nopt += writeReplyOption(optBuf[nopt:], OptSubnetMask, maskBuf[:])
	}
	if sv.dns != [4]byte{} {
		nopt += writeReplyOption(optBuf[nopt:], OptDNSServers, sv.dns[:])
	}
	if sv.leaseSeconds > 0 {
		var tmp [4]byte
		binary.BigEndian.PutUint32(tmp[:], sv.leaseSeconds)
		nopt += writeReplyOption(optBuf[nopt:], OptIPAddressLeaseTime, tmp[:])
		binary.BigEndian.PutUint32(tmp[:], sv.leaseSeconds/2)
		nopt += writeReplyOption(optBuf[nopt:], OptRenewTimeValue, tmp[:])
		binary.BigEndian.PutUint32(tmp[:], sv.leaseSeconds*7/8)
		nopt += writeReplyOption(optBuf[nopt:], OptRebindingTimeValue, tmp[:])
	}
	optBuf[nopt] = byte(OptEnd)
	return nopt + 1
}

//go:noinline
func (sv *Server) fillReplyHeader(client *serverEntry, dfrm Frame, carrierData []byte, offsetToIP int) error {
	dfrm.ClearHeader()
	dfrm.SetOp(OpReply)
	dfrm.SetHardware(1, 6, 0)
	dfrm.SetXID(client.xid)
	dfrm.SetSecs(0)
	dfrm.SetFlags(0)
	*dfrm.YIAddr() = client.addr
	*dfrm.SIAddr() = sv.siaddr
	*dfrm.GIAddr() = sv.gwaddr
	copy(dfrm.CHAddrAs6()[:], client.hwaddr[:])
	dfrm.SetMagicCookie(MagicCookie)
	if offsetToIP >= 0 {
		if err := internal.SetIPAddrs(carrierData[offsetToIP:], 0, sv.siaddr[:], client.addr[:]); err != nil {
			return err
		}
		// Per RFC 2131 §4.1: unicast Offer/Ack to chaddr because the client
		// does not yet have the offered IP, so no ARP entry exists.
		if offsetToIP >= 14 {
			copy(carrierData[offsetToIP-14:offsetToIP-8], client.hwaddr[:])
		}
	}
	return nil
}

func (sv *Server) addHost(key *[36]byte) *serverEntry {
	if sv.maxClients > 0 && len(sv.hosts) >= sv.maxClients {
		return nil
	}
	sv.hosts = append(sv.hosts, serverEntry{clientID: *key})
	return &sv.hosts[len(sv.hosts)-1]
}

func (sv *Server) deleteHost(key *[36]byte) {
	for i := range sv.hosts {
		if sv.hosts[i].clientID != *key {
			continue
		}
		last := len(sv.hosts) - 1
		sv.hosts[i] = sv.hosts[last]
		sv.hosts[last] = serverEntry{}
		sv.hosts = sv.hosts[:last]
		return
	}
}

func (sv *Server) getClient(key *[36]byte) *serverEntry {
	for i := range len(sv.hosts) {
		if sv.hosts[i].clientID == *key {
			return &sv.hosts[i]
		}
	}
	return nil
}

//go:noinline
func (sv *Server) getClientByIP(ip *[4]byte, key *[36]byte) *serverEntry {
	for i := range len(sv.hosts) {
		entry := &sv.hosts[i]
		if entry.addr == *ip {
			*key = entry.clientID
			return entry
		}
	}
	return nil
}

// allocAddr allocates the next available address from the pool.
// If reqAddr is a usable 4-byte address it is preferred. Returns false if the pool is exhausted.
func (sv *Server) allocAddr(reqAddr []byte) ([4]byte, bool) {
	if len(reqAddr) == 4 && sv.isAddrUsable([4]byte(reqAddr)) {
		return [4]byte(reqAddr), true
	}
	for range len(sv.hosts) + 6 {
		a := sv.nextAddr
		sv.nextAddr = sv.subnet.Next(a)
		if sv.isAddrUsable(a) {
			return a, true
		}
	}
	return [4]byte{}, false
}

// isAddrUsable reports whether addr may be leased: inside the subnet, not the
// network or broadcast address, not an address the server advertises and not already leased.
func (sv *Server) isAddrUsable(addr [4]byte) bool {
	if !sv.subnet.Contains(addr) || addr == sv.siaddr || addr == sv.gwaddr || addr == sv.dns {
		return false
	}
	hostMask := ^uint32(0) >> sv.subnet.Bits()
	host := binary.BigEndian.Uint32(addr[:]) & hostMask
	return host != 0 && host != hostMask && !sv.isAddrAssigned(&addr)
}

func (sv *Server) isAddrAssigned(addr *[4]byte) bool {
	for i := range len(sv.hosts) {
		if sv.hosts[i].addr == *addr {
			return true
		}
	}
	return false
}
