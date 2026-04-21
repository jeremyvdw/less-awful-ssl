(ns less.awful.ssl
  "Interacting with the Java crypto APIs is one of the worst things you can do
  as a developer. I'm so sorry about all of this."
  (:require
   [clojure.java.io :as io]
   clojure.stacktrace)
  (:import
   (java.io BufferedReader InputStreamReader PrintWriter)
   (java.net InetSocketAddress)
   (java.security KeyFactory KeyStore)
   (java.security.cert Certificate CertificateFactory)
   (java.security.spec PKCS8EncodedKeySpec)
   (javax.net.ssl
    KeyManager
    KeyManagerFactory
    SSLContext
    SSLServerSocket
    SSLSocket
    TrustManager
    TrustManagerFactory
    X509KeyManager
    X509TrustManager)))

(defmacro base64->binary [string]
  (if (try (import 'java.util.Base64)
           (catch ClassNotFoundException _))
    `(let [^String s# ~string]
       (.decode (java.util.Base64/getMimeDecoder) s#))
    (do
      (import 'javax.xml.bind.DatatypeConverter)
      `(javax.xml.bind.DatatypeConverter/parseBase64Binary ~string))))

(def ^CertificateFactory x509-cert-factory
  "The X.509 certificate factory"
  (CertificateFactory/getInstance "X.509"))

(def ^KeyFactory rsa-key-factory
  "An RSA key factory"
  (KeyFactory/getInstance "RSA"))

(def key-store-password
  "You know, a mandatory password stored in memory so we can... encrypt... data
  stored in memory."
  (char-array "GheesBetDyPhuvwotNolofamLydMues9"))

(defn load-certificate
  "Loads an X.509 certificate from a file."
  ^Certificate [file]
  (with-open [stream (io/input-stream file)]
    (.generateCertificate x509-cert-factory stream)))

(defn ^"[Ljava.security.cert.Certificate;" load-certificate-chain
  "Loads an X.509 certificate chain from a file."
  [file]
  (with-open [stream (io/input-stream file)]
    (let [^"[Ljava.security.cert.Certificate;" ar (make-array Certificate 0)]
      (.toArray (.generateCertificates x509-cert-factory stream) ar))))

(defn private-key
  "Loads a private key from a PKCS8 file."
  [file]
  (->> file
       slurp
    ; LOL Java
       (re-find #"(?ms)^-----BEGIN ?.*? PRIVATE KEY-----$(.+)^-----END ?.*? PRIVATE KEY-----$")
       last
       base64->binary
       PKCS8EncodedKeySpec.
       (.generatePrivate rsa-key-factory)))

(defn key-store
  "Makes a keystore from a PKCS8 private key file, a public cert file, and the
  signing CA certificate."
  [key-file cert-file]
  (let [key     (private-key key-file)
        certs   (load-certificate-chain cert-file)]
    (doto (KeyStore/getInstance (KeyStore/getDefaultType))
      (.load nil nil)
      ; alias, private key, password, certificate chain
      (.setKeyEntry "cert" key key-store-password certs))))

(defn trust-store
  "Makes a trust store, suitable for backing a TrustManager, out of a CA cert
  file."
  [ca-cert-file]
  (doto (KeyStore/getInstance "JKS")
    (.load nil nil)
    (.setCertificateEntry "cacert" (load-certificate ca-cert-file))))

(defn trust-manager
  "An X.509 trust manager for a KeyStore."
  [^KeyStore key-store]
  (let [factory (TrustManagerFactory/getInstance "PKIX" "SunJSSE")]
    ; I'm concerned that getInstance might return the *same* factory each time,
    ; so we'll defensively lock before mutating here:
    (locking factory
      (->> (doto factory (.init key-store))
           .getTrustManagers
           (filter (partial instance? X509TrustManager))
           first))))

(defn key-manager
  "An X.509 key manager for a KeyStore."
  ([key-store password]
   (let [factory (KeyManagerFactory/getInstance "SunX509" "SunJSSE")]
     (locking factory
       (->> (doto factory (.init key-store, password))
            .getKeyManagers
            (filter (partial instance? X509KeyManager))
            first))))
  ([key-store]
   (key-manager key-store key-store-password)))

(defn ssl-context-generator
  "Returns a function that yields SSL contexts. Takes a PKCS8 key file, a
  certificate file, and optionally, a trusted CA certificate used to verify peers.
  The arity-1 body accepts a trusted CA certificate only."
  ([key-file cert-file ca-cert-file]
   (let [key-manager (key-manager (key-store key-file cert-file))
         trust-manager (trust-manager (trust-store ca-cert-file))]
     (fn build-context []
       (doto (SSLContext/getInstance "TLSv1.3")
         (.init (into-array KeyManager [key-manager])
                (into-array TrustManager [trust-manager])
                nil)))))
  ([key-file cert-file]
   (let [key-manager (key-manager (key-store key-file cert-file))]
     (fn build-context []
       (doto (SSLContext/getInstance "TLSv1.3")
         (.init (into-array KeyManager [key-manager])
                nil
                nil)))))
  ([ca-cert-file]
   (let [trust-manager (trust-manager (trust-store ca-cert-file))]
     (fn build-context []
       (doto (SSLContext/getInstance "TLSv1.3")
         (.init nil
                (into-array TrustManager [trust-manager])
                nil))))))

(defn ssl-context
  "Given a PKCS8 key file, a certificate file, and optionally, a trusted CA certificate
  used to verify peers, returns an SSLContext. The arity-1 body accepts a single trusted
  CA certificate which is commonly used to reach databases."
  (^SSLContext [key-file cert-file ca-cert-file]
   ((ssl-context-generator key-file cert-file ca-cert-file)))
  (^SSLContext [key-file cert-file]
   ((ssl-context-generator key-file cert-file)))
  (^SSLContext [ca-cert-file]
   ((ssl-context-generator ca-cert-file))))

(def enabled-protocols
  "An array of protocols we support."
  (into-array String ["TLSv1.3" "TLSv1.2" "TLSv1.1" "TLSv1"]))

(defn server-socket
  "Given an SSL context, makes a server SSLSocket."
  ^SSLServerSocket [^SSLContext context ^String host port]
  (let [^SSLServerSocket sock (.. context
                                  getServerSocketFactory
                                  createServerSocket)]
    (doto sock
      (.bind (InetSocketAddress. host ^int port))
      (.setNeedClientAuth true)
      (.setEnabledProtocols enabled-protocols))))

(defn socket
  "Given an SSL context, makes a client SSLSocket."
  ^SSLSocket [^SSLContext context ^String host port]
  (let [^SSLSocket sock (-> context
                            .getSocketFactory
                            (.createSocket host ^int port))]
    (.setEnabledProtocols sock enabled-protocols)
    sock))

(defn test-ssl
  "Given keys and certificates for a client and server, and the signing CA for
  both, verify that we can use those files to make an SSL connection."
  [client-key-file client-cert-file
   server-key-file server-cert-file
   ca-cert-file]

  (let [port (+ 1024 (int (rand 60000)))
        started (promise)

        ; A dumb echo server
        server
        (future
          (try
            (with-open [server (server-socket (ssl-context server-key-file
                                                           server-cert-file
                                                           ca-cert-file)
                                              "localhost"
                                              port)]
              (prn :accepting)
              (deliver started :ready)
              (with-open [sock (.accept server)
                          in  (-> sock
                                  .getInputStream
                                  InputStreamReader.
                                  BufferedReader.)
                          out (PrintWriter. (.getOutputStream sock))]
                (prn :accepted)
                (loop []
                  (when-let [s (.readLine in)]
                    (prn :server-got s)
                    (.println out s)
                    (.flush out)
                    (prn :server-sent s)
                    (recur)))
                (prn :server-done)))
            (catch Throwable t
              (clojure.stacktrace/print-stack-trace t))))]

    @started

    ; Connect to the local server, send some text, and verify it came back
    (prn :connecting)
    (with-open [sock (socket (ssl-context client-key-file
                                          client-cert-file
                                          ca-cert-file)
                             "localhost"
                             port)
                in (-> sock
                       .getInputStream
                       InputStreamReader.
                       BufferedReader.)
                out (PrintWriter. (.getOutputStream sock))]
      (prn :connected)
      (.println out "hi")
      (.flush out)
      (prn :client-sent)
      (let [response (.readLine in)]
        (prn :client-got response)
        (if (= "hi\n" response)
          :ok
          [:wrong response]))
      (prn :client-done))

    (prn :waiting-for-server)
    @server))

(comment
  (test-ssl
   "resources/client-key.pem"
   "resources/client-cert.pem"
   "resources/server-key.pem"
   "resources/server-cert.pem"
   "resources/ca-cert.pem"))
