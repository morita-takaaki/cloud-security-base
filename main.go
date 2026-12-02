package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
)

type Server struct{ db *sql.DB }
type User struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

func jsonReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func errReply(w http.ResponseWriter, status int, msg string) {
	jsonReply(w, status, map[string]string{"error": msg})
}
func safeRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin != "" {
		expected := "https://" + r.Host
		if origin != expected {
			errReply(w, 403, "異なるサイトからの操作は許可されません")
			return false
		}
	} else if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		errReply(w, 403, "異なるサイトからの操作は許可されません")
		return false
	}
	return true
}
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		if !safeRequest(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		errReply(w, 400, "入力形式が正しくありません")
		return false
	}
	if d.Decode(new(any)) != io.EOF {
		errReply(w, 400, "JSONは1つだけ送信してください")
		return false
	}
	return true
}
func (s *Server) current(r *http.Request) (User, bool) {
	var u User
	c, e := r.Cookie("session")
	if e != nil {
		return u, false
	}
	e = s.db.QueryRow(`SELECT users.id,users.username,users.role FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token=? AND sessions.expires_at > ?`, c.Value, time.Now().Unix()).Scan(&u.ID, &u.Username, &u.Role)
	return u, e == nil
}
func (s *Server) require(next http.HandlerFunc, admin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.current(r)
		if !ok {
			errReply(w, 401, "ログインしてください")
			return
		}
		if admin && u.Role != "admin" {
			errReply(w, 403, "管理者のみ利用できます")
			return
		}
		next(w, r)
	}
}
func (s *Server) page(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.current(r); !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}
func validUsername(v string) bool {
	for _, c := range v {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var a struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &a) {
		return
	}
	a.Username = strings.TrimSpace(a.Username)
	if len(a.Username) < 3 || len(a.Username) > 32 || len(a.Password) < 12 || len(a.Password) > 72 || !validUsername(a.Username) {
		errReply(w, 400, "IDは3～32文字、パスワードは12～72文字にしてください")
		return
	}
	hash, e := bcrypt.GenerateFromPassword([]byte(a.Password), bcrypt.DefaultCost)
	if e != nil {
		errReply(w, 500, "登録失敗")
		return
	}
	_, e = s.db.Exec(`INSERT INTO users(username,password_hash,role) VALUES(?,?,'user')`, a.Username, string(hash))
	if e != nil {
		errReply(w, 409, "IDが既に使用されているか、登録に失敗しました")
		return
	}
	jsonReply(w, 201, map[string]string{"message": "登録しました"})
}
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var a struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &a) {
		return
	}
	var id int64
	var hash string
	e := s.db.QueryRow(`SELECT id,password_hash FROM users WHERE username=?`, a.Username).Scan(&id, &hash)
	if e != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(a.Password)) != nil {
		errReply(w, 401, "IDまたはパスワードが違います")
		return
	}
	b := make([]byte, 32)
	if _, e = rand.Read(b); e != nil {
		errReply(w, 500, "ログイン失敗")
		return
	}
	token := hex.EncodeToString(b)
	_, e = s.db.Exec(`INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)`, token, id, time.Now().Add(8*time.Hour).Unix())
	if e != nil {
		errReply(w, 500, "ログイン失敗")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 8 * 3600})
	jsonReply(w, 200, map[string]string{"message": "ログインしました"})
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	if c, e := r.Cookie("session"); e == nil {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE token=?`, c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	jsonReply(w, 200, map[string]string{"message": "ログアウトしました"})
}
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	u, ok := s.current(r)
	if !ok {
		errReply(w, 401, "ログインしてください")
		return
	}
	jsonReply(w, 200, u)
}
func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	rows, e := s.db.Query(`SELECT id,username,role FROM users ORDER BY id`)
	if e != nil {
		errReply(w, 500, "読み取り失敗")
		return
	}
	defer rows.Close()
	users := []User{}
	for rows.Next() {
		var u User
		if rows.Scan(&u.ID, &u.Username, &u.Role) == nil {
			users = append(users, u)
		}
	}
	jsonReply(w, 200, users)
}
func (s *Server) init() error {
	_, e := s.db.Exec(`PRAGMA foreign_keys=ON; CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','user')));CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires_at INTEGER NOT NULL);`)
	return e
}
func setupAdmin(db *sql.DB) error {
	p := os.Getenv("ADMIN_PASSWORD")
	if p == "" {
		fmt.Print("管理者 admin1 のパスワードを入力してください（12～72バイト）: ")
		line, e := bufio.NewReader(os.Stdin).ReadString('\n')
		if e != nil && e != io.EOF {
			return fmt.Errorf("パスワードを読み取れませんでした: %w", e)
		}
		p = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	}
	if len(p) < 12 || len(p) > 72 {
		return errors.New("パスワードは12～72バイトで入力してください")
	}
	h, e := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost)
	if e != nil {
		return e
	}
	result, e := db.Exec(`
		INSERT INTO users(username,password_hash,role) VALUES('admin1',?,'admin')
		ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash
		WHERE users.role='admin'
	`, string(h))
	if e != nil {
		return e
	}
	changed, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if changed == 0 {
		return errors.New("admin1 は一般ユーザーとして登録済みです")
	}
	return nil
}
func main() {
	if e := os.MkdirAll("data", 0700); e != nil {
		log.Fatal(e)
	}
	db, e := sql.Open("sqlite3", "file:data/app.db?_busy_timeout=5000&_foreign_keys=on")
	if e != nil {
		log.Fatal(e)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	s := &Server{db}
	if e = s.init(); e != nil {
		log.Fatal(e)
	}
	if len(os.Args) > 1 && os.Args[1] == "--setup-admin" {
		if e = setupAdmin(db); e != nil {
			log.Fatal(e)
		}
		fmt.Println("管理者 admin1 のパスワードを設定しました")
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/register", s.register)
	mux.HandleFunc("/api/login", s.login)
	mux.HandleFunc("/api/logout", s.logout)
	mux.HandleFunc("/api/me", s.me)
	mux.HandleFunc("/api/admin/users", s.require(s.adminUsers, true))
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(405)
			return
		}
		http.ServeFile(w, r, "static/login.html")
	})
	mux.HandleFunc("/app", s.page(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(405)
			return
		}
		http.ServeFile(w, r, "static/app.html")
	}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", 303) })
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))
	RegisterStudentApp(mux, s)
	cert, key := "cert.pem", "key.pem"
	if _, e = os.Stat(cert); e != nil {
		log.Fatal("cert.pem がありません。READMEの証明書作成手順を実行してください")
	}
	if _, e = os.Stat(key); e != nil {
		log.Fatal("key.pem がありません")
	}
	server := &http.Server{Addr: ":8443", Handler: securityHeaders(mux), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	abs, _ := filepath.Abs("data/app.db")
	log.Printf("HTTPS :8443 / DB %s", abs)
	log.Fatal(server.ListenAndServeTLS(cert, key))
}