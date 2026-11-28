// Copyright 2025 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

// checksumContent returns the hex-encoded SHA-256 checksum of the given
// configuration content.
func checksumContent(yamlContent []byte) (string, error) {
	hash := sha256.New()
	if _, err := hash.Write(yamlContent); err != nil {
		return "", fmt.Errorf("error hashing YAML content: %w", err)
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

// GenerateChecksum returns the hex-encoded SHA-256 checksum of the file at
// yamlFilePath.
func GenerateChecksum(yamlFilePath string) (string, error) {
	yamlContent, err := os.ReadFile(yamlFilePath)
	if err != nil {
		return "", fmt.Errorf("error reading YAML file: %w", err)
	}
	return checksumContent(yamlContent)
}
