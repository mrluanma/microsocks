# MicroSocks - SOCKS5 server, implemented in Janet.
#
# A Janet port of the C microsocks server. SOCKS5 (RFC 1928) and HTTP CONNECT
# clients are auto-detected on the same port. Concurrency is provided by
# Janet's event loop: each accepted connection gets its own task fiber.
#
# Run:
#   janet microsocks.janet [-1] [-q] [-t timeout] [-i listenip] [-p port]
#                          [-u user] [-P pass] [-b bindaddr] [-w ips]
#
# All arguments are optional. By default listenip is 0.0.0.0 and port 1080.

### Configuration #########################################################

(def- config @{
  :listen-ip "0.0.0.0"
  :port 1080
  :auth-user nil
  :auth-pass nil
  :bind-host nil
  :timeout 0
  :handshake-timeout 30
  :max-clients 0
  :quiet false
  :auth-once false
  :whitelist @{}
})

(defn- log [& args]
  (unless (config :quiet)
    (eprint ;args)))

# All client fibers run on one event loop, so this needs no lock.
(var active-clients 0)

(defn- usage []
  (eprint
    "MicroSocks SOCKS5 Server (Janet implementation)\n"
    "------------------------------------------------\n"
    "SOCKS5 and HTTP CONNECT clients are auto-detected on the same port.\n"
    "usage: janet microsocks.janet -1 -q -t timeout -i listenip -p port -u user -P pass -b bindaddr -w ips\n"
    "all arguments are optional; by default listenip is 0.0.0.0 and port 1080.\n"
    "-q disable logging\n"
    "-b ip  bind outgoing connections to this ip\n"
    "-t sec inactivity timeout for relayed data (0 = wait indefinitely)\n"
    "-T sec handshake timeout, default 30 (0 = no timeout)\n"
    "-c n   maximum concurrent clients (0 = unlimited)\n"
    "-w ips comma separated whitelist of clients that need no authentication\n"
    "-1     auth-once: whitelist a client after one successful login\n"
    "-h     show this help"))

### Protocol constants ####################################################

# SOCKS authentication methods (RFC 1928)
(def AM-NO-AUTH 0)
(def AM-USERNAME 2)
(def AM-INVALID 0xff)

# SOCKS reply codes (RFC 1928)
(def EC-SUCCESS 0)
(def EC-GENERAL-FAILURE 1)
(def EC-NET-UNREACHABLE 3)
(def EC-HOST-UNREACHABLE 4)
(def EC-CONN-REFUSED 5)
(def EC-TTL-EXPIRED 6)
(def EC-COMMAND-NOT-SUPPORTED 7)
(def EC-ADDRESSTYPE-NOT-SUPPORTED 8)

# Static HTTP CONNECT responses
(def HTTP-400 "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
(def HTTP-405 "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\n\r\n")
(def HTTP-407 "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"microsocks\"\r\nContent-Length: 0\r\n\r\n")
(def HTTP-431 "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n")
(def HTTP-200 "HTTP/1.1 200 Connection Established\r\n\r\n")
(def HTTP-502 "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")

### Small helpers #########################################################

(defn- send-bytes [stream & bytes]
  (net/write stream (string/from-bytes ;bytes)))

(defn- socks-reply [client code]
  # BND.ADDR/BND.PORT are filled in with dummy values, just like microsocks does.
  (net/write client (string/from-bytes 5 code 0 1 0 0 0 0 0 0)))

(defn- last-index-of [s ch]
  (var result nil)
  (for i 0 (length s)
    (when (= (get s i) ch)
      (set result i)))
  result)

(defn- format-ipv6 [bytes]
  # The 16 address bytes as a textual IPv6 address (uncompressed but valid).
  (def groups @[])
  (for i 0 8
    (def j (* i 2))
    (array/push groups
                (string/format "%x" (+ (blshift (get bytes j) 8)
                                       (get bytes (inc j))))))
  (string/join groups ":"))

(defn- parse-port [s]
  (var port 0)
  (var ok (> (length s) 0))
  (each b (string/bytes s)
    (when ok
      (if (or (< b 48) (> b 57))
        (set ok false)
        (do
          (set port (+ (* port 10) (- b 48)))
          (when (> port 65535) (set ok false))))))
  (if ok port nil))

(defn- normalize-ip [s]
  # Resolve hostnames and canonicalize address spellings (e.g. IPv6 forms)
  # so that whitelist entries compare equal to net/peername results.
  (try
    (get (net/address-unpack (net/address s 0)) 0)
    ([e] nil)))

(defn- client-ip [stream]
  (try
    (get (net/peername stream) 0)
    ([e] nil)))

(defn- whitelisted? [ip]
  (and ip (truthy? (get (config :whitelist) ip))))

(defn- whitelist-add [ip]
  (when ip
    (put (config :whitelist) ip true)))

(defn- map-connect-error [e]
  (def m (string/ascii-lower (string e)))
  (cond
    (string/find "refused" m) EC-CONN-REFUSED
    (string/find "timed out" m) EC-TTL-EXPIRED
    (and (string/find "unreachable" m) (string/find "host" m)) EC-HOST-UNREACHABLE
    (string/find "unreachable" m) EC-NET-UNREACHABLE
    (or (string/find "address family" m) (string/find "not supported" m)) EC-ADDRESSTYPE-NOT-SUPPORTED
    # Name resolution failures (gai_strerror wording varies by platform).
    (or (string/find "nodename" m) (string/find "name or service" m)
        (string/find "not known" m) (string/find "no address associated" m)
        (string/find "temporary failure" m)) EC-HOST-UNREACHABLE
    true EC-GENERAL-FAILURE))

(defn- connect-target [host port]
  # Returns [stream nil] on success or [nil error-code] on failure.
  # net/connect only tries the first resolved address, so resolve here and
  # walk the full getaddrinfo list, falling back on connect failures.
  (def [addrs rerr] (try [(net/address host port :stream true) nil]
                         ([e] [nil e])))
  (if (not addrs)
    [nil (map-connect-error rerr)]
    (do
      (var stream nil)
      (var lasterr nil)
      (each a addrs
        (when (not stream)
          (def [ip _] (net/address-unpack a))
          (def [s e] (try [(net/connect ip port :stream (config :bind-host) nil) nil]
                          ([err] [nil err])))
          (if s
            (set stream s)
            (set lasterr e))))
      (if stream
        [stream nil]
        [nil (map-connect-error lasterr)]))))

### Buffered reads ########################################################

# The SOCKS handshake can arrive split across arbitrary TCP segments, and a
# client may even send several handshake steps in a single segment. Keep the
# bytes we have read but not yet consumed in :pending.

(defn- make-reader [stream]
  # One absolute deadline for the whole handshake, not a per-read timer, so a
  # client that trickles bytes cannot keep a connection alive indefinitely.
  (def hto (config :handshake-timeout))
  @{ :stream stream
     :pending ""
     :eof false
     :timed-out false
     :deadline (if (> hto 0) (+ (os/clock) hto) nil) })

(defn- reader-fill [rdr &opt n]
  (if (rdr :eof)
    false
    (do
      (def remaining (when (rdr :deadline) (- (rdr :deadline) (os/clock))))
      (if (and remaining (<= remaining 0))
        (do
          (put rdr :eof true)
          (put rdr :timed-out true)
          false)
        (do
          (def data
            (if remaining
              (try (net/read (rdr :stream) (if n n 8192) @"" remaining)
                   ([e fib]
                     (if (>= (os/clock) (rdr :deadline))
                       (do (put rdr :timed-out true) nil)
                       (propagate e fib))))
              (net/read (rdr :stream) (if n n 8192))))
          (if data
            (do
              (put rdr :pending (string (rdr :pending) data))
              true)
            (do
              (put rdr :eof true)
              false)))))))

(defn- reader-take [rdr n]
  (while (and (< (length (rdr :pending)) n) (not (rdr :eof)))
    (reader-fill rdr))
  (if (< (length (rdr :pending)) n)
    nil
    (let [p (rdr :pending)
          result (string/slice p 0 n)]
      (put rdr :pending (string/slice p n))
      result)))

(defn- reader-byte [rdr]
  (when-let [b (reader-take rdr 1)]
    (b 0)))

(defn- reader-peek [rdr]
  (while (and (= 0 (length (rdr :pending))) (not (rdr :eof)))
    (reader-fill rdr))
  (when (> (length (rdr :pending)) 0)
    (get (rdr :pending) 0)))

### HTTP CONNECT support ##################################################

# Janet has no char type: bytes are just integers, so the alphabet constant
# doubles as the definition of every byte value below.
(def- b64-alphabet "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
(def- b64-pad (first "="))

# Byte -> 6-bit value for each base64 alphabet byte, nil when not in it.
# Janet tables are callable, so this still reads as `(b64val b)` at the call site.
(def- b64val
  (tabseq [[v b] :pairs (string/bytes b64-alphabet)] b v))

(defn- b64decode [s]
  (def out @"")
  (var acc 0)
  (var bits 0)
  (each b (string/bytes s)
    (when (= b b64-pad) (break))
    (def v (b64val b))
    (when v
      (set acc (bor (blshift acc 6) v))
      (+= bits 6)
      (when (>= bits 8)
        (-= bits 8)
        (buffer/push-byte out (band (brshift acc bits) 0xff)))))
  (string out))

(defn- find-header [request name]
  # Case insensitive search for a header line, returning its raw value.
  (var pos 0)
  (var result nil)
  (def nlen (length name))
  (while (and (not result) (< pos (length request)))
    (def eol (or (string/find "\r\n" request pos) (length request)))
    (def line (string/slice request pos eol))
    (when (and (>= (length line) nlen)
               (= (string/ascii-lower (string/slice line 0 nlen))
                  (string/ascii-lower name)))
      (set result (string/trim (string/slice line nlen))))
    (set pos (if (= eol (length request)) eol (+ eol 2))))
  result)

(defn- http-read-request [rdr]
  # Returns the request (through the blank line), :too-large, or nil on EOF.
  (while (and (not (string/find "\r\n\r\n" (rdr :pending)))
              (< (length (rdr :pending)) 16384)
              (not (rdr :eof)))
    (reader-fill rdr (min 8192 (- 16384 (length (rdr :pending))))))
  (if-let [idx (string/find "\r\n\r\n" (rdr :pending))]
    (let [end (+ idx 4)
          request (string/slice (rdr :pending) 0 end)]
      (put rdr :pending (string/slice (rdr :pending) end))
      request)
    (if (>= (length (rdr :pending)) 16384) :too-large nil)))

(defn- http-authorized? [request ip]
  (if (not (config :auth-user))
    true
    (if (whitelisted? ip)
      true
      (if-let [auth (find-header request "Proxy-Authorization:")]
        (if (= (string/ascii-lower (string/slice auth 0 6)) "basic ")
          (let [decoded (b64decode (string/slice auth 6))
                expected (string (config :auth-user) ":" (config :auth-pass))]
            (if (= decoded expected)
              (do (when (config :auth-once) (whitelist-add ip)) true)
              false))
          false)
        false))))

(defn- http-handshake [rdr client ip]
  (def request (http-read-request rdr))
  (cond
    (= request :too-large) (do (net/write client HTTP-431) nil)
    (not request) (do (net/write client HTTP-400) nil)
    (not (string/has-prefix? "CONNECT " request)) (do (net/write client HTTP-405) nil)
    true
    (let [rest (string/slice request 8)
          line-end (or (string/find "\r\n" rest) (length rest))
          request-line (string/slice rest 0 line-end)
          space (string/find " " request-line)]
      (if (not space)
        (do (net/write client HTTP-400) nil)
        (let [target (string/slice request-line 0 space)
              proto (string/slice request-line (inc space))
              host (if (string/has-prefix? "[" target)
                     (let [close (string/find "]" target)]
                       (if close (string/slice target 1 close) nil))
                     (if-let [colon (last-index-of target 58)]
                       (string/slice target 0 colon)
                       nil))
              port (if (string/has-prefix? "[" target)
                     (let [close (string/find "]" target)]
                       (if (and close (= (get target (inc close)) 58))
                         (parse-port (string/slice target (+ close 2)))
                         nil))
                     (if-let [colon (last-index-of target 58)]
                       (parse-port (string/slice target (inc colon)))
                       nil))]
          (if (or (not host) (= (length host) 0) (> (length host) 255)
                  (not port) (not= (string/slice proto 0 5) "HTTP/"))
            (do (net/write client HTTP-400) nil)
            (if (not (http-authorized? request ip))
              (do (net/write client HTTP-407) nil)
              (let [[remote ec] (connect-target host port)]
                (if (not remote)
                  (do (net/write client HTTP-502)
                      (log "http connect to " host ":" port " failed: " ec)
                      nil)
                  (do
                    (net/write client HTTP-200)
                    # Forward bytes that followed the headers in the same read.
                    (when (> (length (rdr :pending)) 0)
                      (net/write remote (rdr :pending)))
                    (log "client " ip ": connected to " host ":" port)
                    remote))))))))))

### SOCKS5 handshake ######################################################

(defn- choose-method [methods ip]
  (if (not (config :auth-user))
    (if (string/find (string/from-bytes AM-NO-AUTH) methods) AM-NO-AUTH AM-INVALID)
    (if (and (whitelisted? ip) (string/find (string/from-bytes AM-NO-AUTH) methods))
      AM-NO-AUTH
      (if (string/find (string/from-bytes AM-USERNAME) methods)
        AM-USERNAME
        AM-INVALID))))

(defn- check-credentials [rdr]
  (let [ver (reader-byte rdr)
        ulen (reader-byte rdr)
        user (when ulen (reader-take rdr ulen))
        plen (reader-byte rdr)
        pass (when plen (reader-take rdr plen))]
    (and (= ver 1) user pass
         (= (string user) (config :auth-user))
         (= (string pass) (config :auth-pass)))))

(defn- parse-connect [rdr]
  # Returns {:host h :port p} or nil. The caller has already read the version.
  (let [cmd (reader-byte rdr)
        rsv (reader-byte rdr)
        atyp (reader-byte rdr)]
    (when (and cmd rsv atyp)
      (let [host (case atyp
                   1 (let [b (reader-take rdr 4)]
                       (when b (string/join (map string b) ".")))
                   3 (let [len (reader-byte rdr)
                           name (when len (reader-take rdr len))]
                       (when (and name (> len 0)) (string name)))
                   4 (let [b (reader-take rdr 16)]
                       (when b (format-ipv6 b)))
                   nil)
            portbytes (when host (reader-take rdr 2))
            port (when portbytes
                   (+ (blshift (get portbytes 0) 8) (get portbytes 1)))]
        (cond
          (and (not= atyp 1) (not= atyp 3) (not= atyp 4))
          [:error EC-ADDRESSTYPE-NOT-SUPPORTED]
          (not= cmd 1) [:error EC-COMMAND-NOT-SUPPORTED]
          (not= rsv 0) [:error EC-GENERAL-FAILURE]
          (not host) [:error EC-GENERAL-FAILURE]
          (not port) [:error EC-GENERAL-FAILURE]
          true {:host host :port port})))))

(defn- socks-handshake [rdr client ip]
  (var state :greeting)
  (var remote nil)
  # State machine: greeting -> (auth) -> request
  (var done false)
  (while (not done)
    (case state
      :greeting
      (let [ver (reader-peek rdr)]
        (if (not= ver 5)
          (do
            (set remote (http-handshake rdr client ip))
            (set done true))
          (do
            (reader-byte rdr) # consume the SOCKS version byte
            (def n (or (reader-byte rdr) 0))
            (def methods (or (reader-take rdr n) ""))
            (def meth (choose-method methods ip))
            (send-bytes client 5 meth)
            (case meth
              AM-NO-AUTH (set state :request)
              AM-USERNAME (set state :auth)
              (set done true)))))

      :auth
      (if (not (check-credentials rdr))
        (do
          (send-bytes client 1 1)
          (set done true))
        (do
          (send-bytes client 1 0)
          (when (config :auth-once) (whitelist-add ip))
          (set state :request)))

      :request
      (let [ver (reader-byte rdr)
            result (if (= ver 5)
                     (parse-connect rdr)
                     [:error EC-GENERAL-FAILURE])]
        (if (and (tuple? result) (= (get result 0) :error))
          (do
            (socks-reply client (get result 1))
            (set done true))
          (if (not result)
            (do
              (socks-reply client EC-GENERAL-FAILURE)
              (set done true))
            (let [[r ec] (connect-target (get result :host) (get result :port))]
              (if r
                (do
                  (socks-reply client EC-SUCCESS)
                  (set remote r)
                  (log "client " ip ": connected to " (get result :host) ":"
                       (get result :port))
                  (set done true))
                (do
                  (socks-reply client ec)
                  (set done true)))))))))
  remote)

### Relaying ##############################################################

# One direction of the data pump. On clean src EOF, propagate a half-close to
# dst and report :eof so the other direction can drain to its own end; on a
# write failure report :error, which makes the relay tear down both sides.
# `prelude` is payload the client already sent during the handshake that the
# buffered reader pulled into :pending; forward it before streaming.
(defn- pump [src dst done &opt prelude]
  (def res
    (try
      (do
        (when (and prelude (> (length prelude) 0))
          (net/write dst prelude))
        # Reuse one buffer and read large chunks: per-op cost (fiber switch,
        # ev registration, allocation) dominates at loopback speeds. 256K is
        # near the throughput plateau while keeping per-connection memory at
        # ~512K. net/read returns early on partial data, so latency is kept.
        (def buf @"")
        (def tmo (config :timeout))
        (while true
          (buffer/clear buf)
          (def got (if (> tmo 0)
                     (net/read src 262144 buf tmo)
                     (net/read src 262144 buf)))
          (if (or (nil? got) (= 0 (length got)))
            (break))
          (net/write dst got))
        :eof)
      ([e fib] :error)))
  (when (= res :eof)
    (try (net/shutdown dst :w) ([e fib] nil)))
  (ev/give done res))

# Path to a janet-splice .so; when set, relay uses blocking splice(2) on a
# dedicated OS thread instead of the userspace copy pumps (Linux only).
(def- splice-path (os/getenv "MICROSOCKS_SPLICE"))

(defn- relay [client remote prelude]
  (if splice-path
    (do
      (when (and prelude (> (length prelude) 0))
        (net/write remote prelude))
      (ev/do-thread
        ((get-in (native splice-path) ['relay :value])
         client remote (config :timeout))))
    (do
      (def done (ev/chan 2))
      # Keep task errors away from the root supervisor (no error spam on cancel).
      (def supervisor (ev/chan 16))
      (def fa (ev/go (fn [] (pump client remote done prelude)) nil supervisor))
      (def fb (ev/go (fn [] (pump remote client done)) nil supervisor))
      (var finished 0)
      (while (< finished 2)
        (if (= :error (ev/take done))
          (do
            # Write failure on one side: the other direction is dead too.
            (each f [fa fb]
              (when (or (= (fiber/status f) :new) (= (fiber/status f) :pending))
                (ev/cancel f :closing)))
            (break))
          (++ finished))))))

### Client handling #######################################################

(defn- handle-client [client]
  (def limit (config :max-clients))
  (if (and (> limit 0) (>= active-clients limit))
    (do
      (net/close client)
      (log "rejecting connection: client limit (" limit ") reached"))
    (do
      (++ active-clients)
      (defer (-- active-clients)
        (defer (net/close client)
          (let [ip (client-ip client)]
            (try
              (let [rdr (make-reader client)
                    remote (socks-handshake rdr client ip)]
                (if remote
                  (defer (net/close remote)
                    (relay client remote (rdr :pending)))
                  (when (rdr :timed-out)
                    (log "client " ip ": handshake timed out"))))
              ([e fib]
                (log "client " ip ": " (string e))))))))))

### Command line ##########################################################

(defn- option-value [args i flag inline]
  (if (> (length inline) 0)
    [inline (inc i)]
    (if (< (inc i) (length args))
      [(get args (inc i)) (+ i 2)]
      (do
        (eprint "error: option -" flag " requires an operand\n")
        (os/exit 1)))))

(defn- parse-args [args]
  (var i 1)
  (while (< i (length args))
    (def arg (get args i))
    (cond
      (or (= arg "-h") (= arg "--help"))
      (do (usage) (os/exit 0))

      (= arg "--") (break)

      (string/has-prefix? "-" arg)
      (let [body (string/slice arg 1)
            flag (string/slice body 0 1)
            inline (string/slice body 1)]
        (case flag
          "q" (do (put config :quiet true) (set i (inc i)))
          "1" (do (put config :auth-once true) (set i (inc i)))
          "t" (let [[v ni] (option-value args i flag inline)]
                (put config :timeout (scan-number v))
                (set i ni))
          "T" (let [[v ni] (option-value args i flag inline)]
                (put config :handshake-timeout (scan-number v))
                (set i ni))
          "c" (let [[v ni] (option-value args i flag inline)]
                (put config :max-clients (scan-number v))
                (set i ni))
          "p" (let [[v ni] (option-value args i flag inline)]
                (put config :port (scan-number v))
                (set i ni))
          "i" (let [[v ni] (option-value args i flag inline)]
                (put config :listen-ip v)
                (set i ni))
          "u" (let [[v ni] (option-value args i flag inline)]
                (put config :auth-user v)
                (set i ni))
          "P" (let [[v ni] (option-value args i flag inline)]
                (put config :auth-pass v)
                (set i ni))
          "b" (let [[v ni] (option-value args i flag inline)]
                (put config :bind-host (normalize-ip v))
                (set i ni))
          "w" (let [[v ni] (option-value args i flag inline)]
                (each ip (string/split "," v)
                  (if-let [normalized (normalize-ip ip)]
                    (whitelist-add normalized)
                    (do
                      (eprint "error: failed to resolve " ip "\n")
                      (os/exit 1))))
                (set i ni))
          (do
            (eprint "error: unknown option -" flag "\n")
            (usage)
            (os/exit 1))))

      true
      (do
        (eprint "error: unexpected argument " arg "\n")
        (usage)
        (os/exit 1))))
  config)

(defn- validate-config []
  (when (or (and (config :auth-user) (not (config :auth-pass)))
            (and (not (config :auth-user)) (config :auth-pass)))
    (eprint "error: user and pass must be used together\n")
    (os/exit 1))
  (when (and (or (config :auth-once) (> (length (config :whitelist)) 0))
             (not (config :auth-pass)))
    (eprint "error: -1/-w options must be used together with user/pass\n")
    (os/exit 1)))

### Entry point ###########################################################

(defn main []
  (parse-args (dyn :args))
  (validate-config)
  (log "MicroSocks (Janet) listening on " (config :listen-ip) ":"
       (config :port))
  (def server (net/server (config :listen-ip) (config :port) handle-client))
  # Keep the root fiber alive; all work happens in task fibers.
  (ev/sleep 1e9)
  (net/close server))

(main)
