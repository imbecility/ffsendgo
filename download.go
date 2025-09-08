package ffsendgo

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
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
)

// newEceReader создает новый ридер для расшифровки
func newEceReader(r io.Reader, ikm []byte) *eceReader {
	return &eceReader{
		innerReader: r,
		ikm:         ikm,
		buffer:      new(bytes.Buffer),
	}
}

// initCrypt читает ECE-заголовок и инициализирует шифр
func (er *eceReader) initCrypt() error {
	if er.isInitialized {
		return nil
	}

	header := make([]byte, eceHeaderLen)
	if _, err := io.ReadFull(er.innerReader, header); err != nil {
		return fmt.Errorf("не удалось прочитать ECE-заголовок: %w", err)
	}

	er.salt = header[0:16]
	er.recordSize = binary.BigEndian.Uint32(header[16:20])
	// keyIdLen (header[20]) игнорируется

	var err error
	er.contentEncKey, err = deriveKey(er.ikm, er.salt, hkdfInfoEncryption, eceKeyLen)
	if err != nil {
		return err
	}
	er.nonceBase, err = deriveKey(er.ikm, er.salt, hkdfInfoNonce, eceNonceLen)
	if err != nil {
		return err
	}

	block, err := aes.NewCipher(er.contentEncKey)
	if err != nil {
		return err
	}
	er.gcm, err = cipher.NewGCM(block)
	if err != nil {
		return err
	}

	er.isInitialized = true
	return nil
}

// Read реализует интерфейс io.Reader для зашифрованного потока, читает и расшифровывает следующий блок данных
func (er *eceReader) Read(p []byte) (int, error) {
	if err := er.initCrypt(); err != nil {
		return 0, err
	}

	if er.buffer.Len() > 0 {
		return er.buffer.Read(p)
	}

	if er.isEOF {
		return 0, io.EOF
	}

	encryptedChunk := make([]byte, er.recordSize)
	n, err := io.ReadFull(er.innerReader, encryptedChunk)

	isLastChunk := false
	if err != nil {
		// errors.Is для корректной проверки "обернутых" ошибок
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			if n == 0 {
				er.isEOF = true
				return 0, io.EOF
			}
			encryptedChunk = encryptedChunk[:n]
			isLastChunk = true
			er.isEOF = true
		} else {
			return 0, fmt.Errorf("ошибка чтения зашифрованного потока: %w", err)
		}
	}

	nonce := er.getNonceForSeq(er.seq)
	er.seq++

	plaintext, err := er.gcm.Open(nil, nonce, encryptedChunk, nil)
	if err != nil {
		return 0, fmt.Errorf("ошибка расшифровки чанка #%d: %w", er.seq-1, err)
	}

	unpaddedPlaintext, err := unpad(plaintext, isLastChunk)
	if err != nil {
		return 0, err
	}

	_, _ = er.buffer.Write(unpaddedPlaintext)
	return er.buffer.Read(p)
}

// getNonceForSeq вычисляет nonce для порядкового номера seq путем XOR-операции с базовым nonce
func (er *eceReader) getNonceForSeq(seq uint32) []byte {
	nonce := make([]byte, eceNonceLen)
	copy(nonce, er.nonceBase)
	val := binary.BigEndian.Uint32(nonce[eceNonceLen-4:])
	val ^= seq
	binary.BigEndian.PutUint32(nonce[eceNonceLen-4:], val)
	return nonce
}

// unpad удаляет из блока данных паддинг, состоящий из нулевых байтов и разделителя (1 для промежуточного блока, 2 для последнего).
func unpad(block []byte, last bool) ([]byte, error) {
	for i := len(block) - 1; i >= 0; i-- {
		if block[i] != 0 {
			expectedDelim := byte(1)
			if last {
				expectedDelim = 2
			}
			if block[i] != expectedDelim {
				return nil, fmt.Errorf("неверный разделитель паддинга: ожидался %d, получен %d", expectedDelim, block[i])
			}
			return block[:i], nil
		}
	}
	return nil, fmt.Errorf("не найден разделитель паддинга")
}

// getNonceAndSignature выполняет challenge-response и возвращает подпись
func getNonceAndSignature(client *http.Client, browserURL string, keychain *Keychain, purpose string) (string, error) {
	log.Printf("🔐 получение challenge-nonce от сервера (для %s)...", purpose)
	challengeResp, err := client.Get(browserURL)
	if err != nil {
		return "", fmt.Errorf("не удалось выполнить challenge-запрос: %w", err)
	}
	defer func() {
		if err := challengeResp.Body.Close(); err != nil {
			log.Printf("внимание: не удалось закрыть тело HTTP-ответа: %v", err)
		}
	}()

	// 200 OK и 401 Unauthorized как валидные ответы для получения nonce
	if challengeResp.StatusCode != http.StatusOK && challengeResp.StatusCode != http.StatusUnauthorized {
		if challengeResp.StatusCode == http.StatusNotFound {
			return "", fmt.Errorf("файл не найден (возможно, истек срок действия или он был удален)")
		}
		return "", fmt.Errorf("сервер вернул неожиданный статус на challenge-запрос: %s", challengeResp.Status)
	}

	_, err = io.Copy(io.Discard, challengeResp.Body)
	if err != nil {
		return "", fmt.Errorf("не удалось прочитать тело ответа challenge: %w", err)
	}

	authHeader := challengeResp.Header.Get("WWW-Authenticate")
	if !strings.HasPrefix(authHeader, "send-v1 ") {
		return "", fmt.Errorf("не найден или неверный заголовок WWW-Authenticate: %s", authHeader)
	}
	nonceB64 := strings.TrimPrefix(authHeader, "send-v1 ")

	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		return "", fmt.Errorf("не удалось декодировать nonce: %w", err)
	}

	mac := hmac.New(sha256.New, keychain.AuthKey)
	mac.Write(nonce)
	signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	log.Printf("✅ challenge пройден, подпись сгенерирована (для %s).", purpose)
	return signature, nil
}

// getFileName запрашивает и расшифровывает метаданные для получения имени файла
func getFileName(client *http.Client, host, fileID, signature string, keychain *Keychain) (string, error) {
	log.Println("📝 запрос метаданных файла...")
	apiMetadataURL := fmt.Sprintf("%s/api/metadata/%s", strings.TrimSuffix(host, "/"), fileID)
	req, err := http.NewRequest("GET", apiMetadataURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "send-v1 "+signature)

	metaResp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("ошибка при запросе метаданных: %w", err)
	}

	defer func() {
		if err := metaResp.Body.Close(); err != nil {
			log.Printf("внимание: не удалось закрыть тело HTTP-ответа: %v", err)
		}
	}()

	if metaResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("сервер вернул ошибку при запросе метаданных: %s", metaResp.Status)
	}

	var metadataResp MetadataResponse
	if err := json.NewDecoder(metaResp.Body).Decode(&metadataResp); err != nil {
		return "", fmt.Errorf("не удалось распарсить JSON метаданных: %w", err)
	}

	encryptedMetadata, err := base64.RawURLEncoding.DecodeString(metadataResp.Metadata)
	if err != nil {
		return "", fmt.Errorf("не удалось декодировать строку метаданных: %w", err)
	}

	metaBlock, _ := aes.NewCipher(keychain.MetaKey)
	metaGCM, _ := cipher.NewGCM(metaBlock)
	metaNonce := make([]byte, metaGCM.NonceSize()) // нулевой nonce для метаданных

	metadataJSON, err := metaGCM.Open(nil, metaNonce, encryptedMetadata, nil)
	if err != nil {
		return "", fmt.Errorf("не удалось расшифровать метаданные: %w", err)
	}

	var metadata struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(metadataJSON, &metadata); err != nil {
		return "", fmt.Errorf("не удалось распарсить JSON из расшифрованных метаданных: %w", err)
	}
	log.Printf("✅ имя файла из метаданных: %s", metadata.Name)
	return metadata.Name, nil
}

// EnsureDirExists проверяет существование директории по указанному пути или пытается рекурсивно создать её
func EnsureDirExists(path string) (string, error) {
	cleanPath := filepath.Clean(path)
	info, err := os.Stat(cleanPath)
	if err == nil {
		if !info.IsDir() {
			return "", fmt.Errorf("путь '%s' существует, но не является директорией", path)
		}
		return cleanPath, nil
	}

	if os.IsNotExist(err) {
		err = os.MkdirAll(cleanPath, 0755)
		if err != nil {
			return "", fmt.Errorf("не удалось создать директорию '%s': %w", path, err)
		}
		return cleanPath, nil
	}
	return "", fmt.Errorf("ошибка при проверке пути '%s': %w", path, err)
}

// DownloadFile - основная функция для скачивания файла
func DownloadFile(downloadURL string, overwrite *bool, folder *string) error {
	// 1. парсинг URL
	log.Println("🔎 парсинг URL...")
	matches := ShareURLPattern.FindStringSubmatch(downloadURL)
	if len(matches) < 4 {
		return fmt.Errorf("неверный формат URL. Ожидается: https://.../download/id#secret")
	}
	host, fileID, secret := matches[1], matches[2], matches[3]
	log.Printf("   - хост: %s\n   - ID файла: %s", host, fileID)

	// 2. генерация ключей
	masterKey, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil {
		return fmt.Errorf("неверный секретный ключ в URL: %w", err)
	}
	keychain, err := NewKeychain(masterKey)
	if err != nil {
		return fmt.Errorf("не удалось создать ключи: %w", err)
	}
	log.Println("🔑 ключи успешно сгенерированы.")

	client := &http.Client{Timeout: 30 * time.Second}

	// 3. аутентификация и получение подписи для метаданных
	metaSignature, err := getNonceAndSignature(client, downloadURL, keychain, "метаданных")
	if err != nil {
		return err
	}

	// 4. получение имени файла и формирование пути сохранения
	outputFilename, err := getFileName(client, host, fileID, metaSignature, keychain)
	if err != nil {
		return err
	}
	var outputFilePath string
	if folder != nil && *folder != "" {
		fpath, folderErr := EnsureDirExists(*folder)
		if folderErr != nil {
			return folderErr
		}
		outputFilePath = filepath.Join(fpath, outputFilename)
	} else {
		outputFilePath = outputFilename
	}

	//  5. повторная аутентификация для скачивания файла
	downloadSignature, err := getNonceAndSignature(client, downloadURL, keychain, "скачивания файла")
	if err != nil {
		return err
	}

	// 6. запрос на скачивание файла
	apiDownloadURL := fmt.Sprintf("%s/api/download/%s", strings.TrimSuffix(host, "/"), fileID)
	log.Printf("🚀 запрос на скачивание файла с %s...", apiDownloadURL)
	req, err := http.NewRequest("GET", apiDownloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "send-v1 "+downloadSignature)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ошибка при запросе на скачивание: %w", err)
	}

	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("внимание: не удалось закрыть тело HTTP-ответа: %v", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("сервер вернул ошибку при скачивании: %s", resp.Status)
	}

	// 7. потоковая расшифровка и сохранение
	if !*overwrite {
		if _, err := os.Stat(outputFilePath); !os.IsNotExist(err) {
			return fmt.Errorf("файл '%s' уже существует. удали его или переименуйт, или используй флаг -overwrite", outputFilePath)
		}
	}
	outFile, err := os.Create(outputFilePath)
	if err != nil {
		return fmt.Errorf("не удалось создать выходной файл: %w", err)
	}

	log.Println("⏳ начало скачивания и расшифровки...")
	eceStreamReader := newEceReader(resp.Body, keychain.MasterKey)
	written, err := io.Copy(outFile, eceStreamReader)

	if closeErr := outFile.Close(); closeErr != nil {
		if err != nil {
			return fmt.Errorf("ошибка во время копирования (%v) и ошибка при закрытии файла (%w)", err, closeErr)
		}
		return fmt.Errorf("не удалось корректно закрыть файл '%s': %w", outputFilePath, closeErr)
	}

	if err != nil {
		// при ошибке недокачанный файл удаляется
		_ = os.Remove(outputFilePath)
		return fmt.Errorf("ошибка во время расшифровки и сохранения: %w", err)
	}

	log.Printf("🎉 файл '%s' (%s) успешно скачан и расшифрован!", outputFilePath, HumanReadableSize(written))

	return nil
}
