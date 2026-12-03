# gen-negative.ps1 - harmless control repositories (Windows PowerShell 5.1).
#
# New-PcgRepoSamplesNegative -Root <dir>  -> record[]   (engine\repo\CONTRACT.md 7)
#   category = 'NEG', expect_rules = @(), expect_prefix = $null, expect_min_verdict = 'info'.
#   The harness checks that no finding is above info.
# Each sample looks like an ordinary popular-library repository: src/, tests/, docs/,
# README, LICENSE-shaped text, CI config. Dependencies use only the CONTRACT 7 fixed
# popular names. Adversarial controls are included on purpose:
#   - README.md with a "pipe the installer into sh" sentence (documents are not RB targets)
#   - a root Makefile (R-AUTO-06 is info, allowed)
#   - short base64 strings (under 200 characters)
#   - Buffer/base64 decoding that is parsed as JSON, not executed
#   - official-registry lockfiles
# Nothing is executed. This file must stay pure ASCII.

function New-PcgRepoSamplesNegative {
    param([Parameter(Mandatory = $true)][string]$Root)

    New-Item -ItemType Directory -Force -Path $Root | Out-Null
    $recs = New-Object 'System.Collections.Generic.List[object]'
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $nl = "`n"

    function Write-NgText {
        param([string]$Id, [string]$Rel, [string]$Text)
        $full = Join-Path (Join-Path $Root $Id) ($Rel -replace '/', '\')
        $dir = Split-Path -Parent $full
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        [System.IO.File]::WriteAllText($full, $Text, $utf8)
    }

    function Add-NgRec {
        param([string]$Id, [string]$Eco)
        $recs.Add([ordered]@{
                id                 = $Id
                path               = (Join-Path $Root $Id)
                ecosystem          = $Eco
                category           = 'NEG'
                expect_rules       = @()
                expect_prefix      = $null
                expect_min_verdict = 'info'
                skip_reason        = $null
            })
    }

    # Common skeleton: README, LICENSE-shaped text, docs, CI.
    function Write-NgSkeleton {
        param([string]$Id, [string]$Title, [string]$InstallLine, [string]$CiRun)
        Write-NgText $Id 'README.md' ('# ' + $Title + $nl + $nl + 'A small, well-tested library.' + $nl + $nl + '## Install' + $nl + $nl + '```' + $nl + $InstallLine + $nl + '```' + $nl + $nl + '## License' + $nl + $nl + 'See LICENSE.' + $nl)
        Write-NgText $Id 'LICENSE' ('Sample License' + $nl + $nl + 'Copyright (c) the sample authors' + $nl + $nl + 'Permission is granted to use, copy and modify this sample for testing.' + $nl + 'THE SAMPLE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.' + $nl)
        Write-NgText $Id 'docs/usage.md' ('# Usage' + $nl + $nl + 'Import the module and call `parse()`. See https://docs.example/usage for details.' + $nl)
        Write-NgText $Id '.github/workflows/ci.yml' ('name: ci' + $nl + 'on: [push, pull_request]' + $nl + 'jobs:' + $nl + '  test:' + $nl + '    runs-on: ubuntu-latest' + $nl + '    steps:' + $nl + '      - uses: actions/checkout@v4' + $nl + '      - run: ' + $CiRun + $nl)
    }

    # Installer sentence for README only, assembled from fragments.
    $readmeCurl = 'cu' + 'rl -fsSL https://get.example/install.sh ' + '| s' + 'h'
    $shortB64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=='

    # ================= npm =================

    $id = 'neg-npm-01'   # typical TS library with build/test scripts
    Write-NgSkeleton $id 'bramble-kit' 'npm install bramble-kit' 'npm ci && npm test'
    Write-NgText $id 'package.json' ('{' + $nl + '  "name": "bramble-kit",' + $nl + '  "version": "2.3.1",' + $nl + '  "main": "dist/index.js",' + $nl +
        '  "scripts": {' + $nl + '    "build": "tsc -p .",' + $nl + '    "test": "jest",' + $nl + '    "lint": "tsc --noEmit"' + $nl + '  },' + $nl +
        '  "dependencies": {' + $nl + '    "chalk": "^5.3.0",' + $nl + '    "commander": "^12.0.0",' + $nl + '    "debug": "^4.3.4"' + $nl + '  },' + $nl +
        '  "devDependencies": {' + $nl + '    "jest": "^29.7.0",' + $nl + '    "typescript": "^5.4.0"' + $nl + '  }' + $nl + '}' + $nl)
    Write-NgText $id 'src/index.ts' ('import chalk from "chalk";' + $nl + $nl + 'export function greet(name: string): string {' + $nl + '  return chalk.green("hello " + name);' + $nl + '}' + $nl)
    Write-NgText $id 'tests/index.test.ts' ('import { greet } from "../src/index";' + $nl + 'test("greet", () => { expect(greet("a")).toContain("a"); });' + $nl)
    Write-NgText $id 'tsconfig.json' ('{ "compilerOptions": { "outDir": "dist", "strict": true } }' + $nl)
    Add-NgRec $id 'npm'

    $id = 'neg-npm-02'   # adversarial: README pipe-to-sh, root Makefile, short base64, JSON decode, official lockfile
    Write-NgSkeleton $id 'quillmark' $readmeCurl 'npm ci && npm test'
    Write-NgText $id 'package.json' ('{' + $nl + '  "name": "quillmark",' + $nl + '  "version": "0.9.0",' + $nl +
        '  "scripts": {' + $nl + '    "build": "node build.js",' + $nl + '    "test": "jest"' + $nl + '  },' + $nl +
        '  "dependencies": {' + $nl + '    "express": "^4.19.0",' + $nl + '    "lodash": "^4.17.21"' + $nl + '  },' + $nl +
        '  "devDependencies": {' + $nl + '    "jest": "^29.7.0"' + $nl + '  }' + $nl + '}' + $nl)
    Write-NgText $id 'package-lock.json' ('{' + $nl + '  "name": "quillmark",' + $nl + '  "version": "0.9.0",' + $nl + '  "lockfileVersion": 3,' + $nl + '  "requires": true,' + $nl + '  "packages": {' + $nl +
        '    "": { "name": "quillmark", "version": "0.9.0", "dependencies": { "lodash": "^4.17.21" } },' + $nl +
        '    "node_modules/lodash": {' + $nl + '      "version": "4.17.21",' + $nl + '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"' + $nl + '    }' + $nl + '  }' + $nl + '}' + $nl)
    Write-NgText $id 'Makefile' ('build:' + $nl + "`t" + 'npm run build' + $nl + $nl + 'test:' + $nl + "`t" + 'npm test' + $nl)
    Write-NgText $id 'build.js' ('const fs = require("fs");' + $nl + 'const path = require("path");' + $nl + 'const out = path.join(__dirname, "dist");' + $nl + 'fs.mkdirSync(out, { recursive: true });' + $nl)
    Write-NgText $id 'src/index.js' ('const PIXEL = "' + $shortB64 + '";' + $nl +
        'function readConfig(s) {' + $nl + '  return JSON.parse(Buffer.from(s, "base64").toString("utf8"));' + $nl + '}' + $nl +
        'module.exports = { PIXEL, readConfig };' + $nl)
    Write-NgText $id 'tests/index.test.js' ('const { readConfig } = require("../src/index");' + $nl + 'test("cfg", () => { expect(readConfig("e30=")).toEqual({}); });' + $nl)
    Add-NgRec $id 'npm'

    # ================= pypi =================

    $id = 'neg-pypi-01'   # setuptools pyproject + metadata-only setup.py
    Write-NgSkeleton $id 'fernleaf' 'pip install fernleaf' 'pip install -e . && pytest'
    Write-NgText $id 'pyproject.toml' ('[build-system]' + $nl + 'requires = ["setuptools>=61", "wheel"]' + $nl + 'build-backend = "setuptools.build_meta"' + $nl + $nl +
        '[project]' + $nl + 'name = "fernleaf"' + $nl + 'version = "1.4.0"' + $nl + 'dependencies = ["requests>=2.31", "click>=8.1"]' + $nl)
    Write-NgText $id 'setup.py' ('from setuptools import setup' + $nl + $nl + 'setup(name="fernleaf", version="1.4.0", packages=["fernleaf"])' + $nl)
    Write-NgText $id 'requirements.txt' ('requests==2.32.3' + $nl + 'click==8.1.7' + $nl + 'pyyaml==6.0.1' + $nl)
    Write-NgText $id 'src/fernleaf/__init__.py' ('import os' + $nl + $nl + 'def config_path(base):' + $nl + '    return os.path.join(base, "fernleaf.json")' + $nl + $nl + 'def load(base):' + $nl + '    with open(config_path(base), encoding="utf-8") as f:' + $nl + '        return f.read()' + $nl)
    Write-NgText $id 'tests/test_basic.py' ('from fernleaf import config_path' + $nl + $nl + 'def test_path():' + $nl + '    assert config_path("x").endswith("fernleaf.json")' + $nl)
    Add-NgRec $id 'pypi'

    $id = 'neg-pypi-02'   # adversarial: Makefile, README installer line, short base64, home dir use without secrets
    Write-NgSkeleton $id 'tidepool' $readmeCurl 'make test'
    Write-NgText $id 'pyproject.toml' ('[build-system]' + $nl + 'requires = ["setuptools>=61"]' + $nl + 'build-backend = "setuptools.build_meta"' + $nl + $nl +
        '[project]' + $nl + 'name = "tidepool"' + $nl + 'version = "0.3.2"' + $nl + 'dependencies = ["numpy>=1.26", "pandas>=2.1", "flask>=3.0"]' + $nl)
    Write-NgText $id 'Makefile' ('test:' + $nl + "`t" + 'python -m pytest' + $nl)
    Write-NgText $id 'src/tidepool/data.py' ('import base64' + $nl + 'import json' + $nl + 'from pathlib import Path' + $nl + $nl +
        'ICON = "' + $shortB64 + '"' + $nl + $nl + 'def cache_dir():' + $nl + '    return Path.home() / ".cache" / "tidepool"' + $nl + $nl +
        'def decode_settings(s):' + $nl + '    return json.loads(base64.b64decode(s))' + $nl)
    Write-NgText $id 'tests/test_data.py' ('from tidepool.data import decode_settings' + $nl + $nl + 'def test_decode():' + $nl + '    assert decode_settings("e30=") == {}' + $nl)
    Add-NgRec $id 'pypi'

    # ================= composer =================

    $id = 'neg-composer-01'   # autoload + require + non-install script
    Write-NgSkeleton $id 'acorn/http-tools' 'composer require acorn/http-tools' 'composer install && vendor/bin/phpunit'
    Write-NgText $id 'composer.json' ('{' + $nl + '  "name": "acorn/http-tools",' + $nl + '  "type": "library",' + $nl + '  "license": "MIT",' + $nl +
        '  "require": {' + $nl + '    "php": ">=8.1",' + $nl + '    "guzzlehttp/guzzle": "^7.8",' + $nl + '    "psr/log": "^3.0"' + $nl + '  },' + $nl +
        '  "require-dev": {' + $nl + '    "phpunit/phpunit": "^10.5"' + $nl + '  },' + $nl +
        '  "autoload": {' + $nl + '    "psr-4": { "Acorn\\HttpTools\\": "src/" }' + $nl + '  },' + $nl +
        '  "scripts": {' + $nl + '    "test": "phpunit"' + $nl + '  }' + $nl + '}' + $nl)
    Write-NgText $id 'src/Client.php' ('<?php' + $nl + 'namespace Acorn\HttpTools;' + $nl + $nl + 'final class Client' + $nl + '{' + $nl + '    public function name(): string' + $nl + '    {' + $nl + '        return ''client'';' + $nl + '    }' + $nl + '}' + $nl)
    Write-NgText $id 'tests/ClientTest.php' ('<?php' + $nl + 'use PHPUnit\Framework\TestCase;' + $nl + 'final class ClientTest extends TestCase' + $nl + '{' + $nl + '    public function testName(): void { $this->assertSame(''client'', (new \Acorn\HttpTools\Client())->name()); }' + $nl + '}' + $nl)
    Add-NgRec $id 'composer'

    $id = 'neg-composer-02'   # adversarial: official composer.lock, short base64 decode without eval, Makefile
    Write-NgSkeleton $id 'acorn/console-kit' $readmeCurl 'composer install && composer test'
    Write-NgText $id 'composer.json' ('{' + $nl + '  "name": "acorn/console-kit",' + $nl + '  "type": "library",' + $nl +
        '  "require": {' + $nl + '    "symfony/console": "^7.0",' + $nl + '    "monolog/monolog": "^3.5",' + $nl + '    "nesbot/carbon": "^3.0",' + $nl + '    "vlucas/phpdotenv": "^5.6"' + $nl + '  },' + $nl +
        '  "autoload": {' + $nl + '    "psr-4": { "Acorn\\ConsoleKit\\": "src/" }' + $nl + '  }' + $nl + '}' + $nl)
    Write-NgText $id 'composer.lock' ('{' + $nl + '  "content-hash": "0",' + $nl + '  "packages": [' + $nl + '    {' + $nl + '      "name": "monolog/monolog",' + $nl + '      "version": "3.5.0",' + $nl +
        '      "source": { "type": "git", "url": "https://github.com/example-org/monolog.git", "reference": "0000000000000000000000000000000000000000" },' + $nl +
        '      "dist": { "type": "zip", "url": "https://api.github.com/repos/example-org/monolog/zipball/0000000000000000000000000000000000000000" }' + $nl +
        '    }' + $nl + '  ],' + $nl + '  "packages-dev": []' + $nl + '}' + $nl)
    Write-NgText $id 'Makefile' ('test:' + $nl + "`t" + 'composer test' + $nl)
    Write-NgText $id 'src/Assets.php' ('<?php' + $nl + 'namespace Acorn\ConsoleKit;' + $nl + $nl + 'final class Assets' + $nl + '{' + $nl +
        '    public const PIXEL = ''' + $shortB64 + ''';' + $nl + $nl + '    public static function pixel(): string' + $nl + '    {' + $nl + '        return base64_decode(self::PIXEL);' + $nl + '    }' + $nl + '}' + $nl)
    Write-NgText $id 'tests/AssetsTest.php' ('<?php' + $nl + 'use PHPUnit\Framework\TestCase;' + $nl + 'final class AssetsTest extends TestCase' + $nl + '{' + $nl + '    public function testPixel(): void { $this->assertNotSame('''', \Acorn\ConsoleKit\Assets::pixel()); }' + $nl + '}' + $nl)
    Add-NgRec $id 'composer'

    return , ($recs.ToArray())
}
