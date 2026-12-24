#!/usr/bin/env node

const { program } = require('commander');
const chalk = require('chalk');
const ora = require('ora');

const { scanPorts, quickScan, COMMON_PORTS } = require('../core/port-scanner');
const { checkUrl, checkSecurityHeaders, checkSSL } = require('../core/url-checker');
const { checkPassword, checkPasswordSync, generateStrongPassword, generatePassphrase, COMMON_PASSWORDS_COUNT } = require('../core/password-checker');

// Banner
const banner = `
${chalk.cyan('╔═══════════════════════════════════════════════════════════╗')}
${chalk.cyan('║')}  ${chalk.bold.white('🔒 Security Scanner')} ${chalk.gray('- Cybersecurity Toolkit')}             ${chalk.cyan('║')}
${chalk.cyan('║')}  ${chalk.gray('Port Scan | URL Security | Password Analysis')}            ${chalk.cyan('║')}
${chalk.cyan('╚═══════════════════════════════════════════════════════════╝')}
`;

program
  .name('security-scanner')
  .description('Mini Security Scanner - Cybersecurity Toolkit')
  .version('1.0.0');

// ═══════════════════════════════════════════════════════════════
// PORT SCAN COMMAND
// ═══════════════════════════════════════════════════════════════
program
  .command('port-scan <host>')
  .description('Perform TCP port scanning')
  .option('-p, --ports <range>', 'Port range (e.g., 1-1000 or 80,443,8080)', '')
  .option('-t, --timeout <ms>', 'Connection timeout (ms)', '2000')
  .option('-c, --concurrency <num>', 'Concurrent connections', '100')
  .option('--quick', 'Quick scan (common ports only)')
  .option('--json', 'JSON output format')
  .action(async (host, options) => {
    if (!options.json) {
      console.log(banner);
      console.log(chalk.bold(`\n🎯 Target: ${chalk.cyan(host)}\n`));
    }

    const spinner = options.json ? null : ora('Starting port scan...').start();

    try {
      let scanOptions = {
        timeout: parseInt(options.timeout),
        concurrency: parseInt(options.concurrency),
        onProgress: spinner ? (scanned, total, openCount) => {
          spinner.text = `Scanning: ${scanned}/${total} ports (${openCount} open found)`;
        } : null
      };

      // Parse port range
      if (options.ports) {
        if (options.ports.includes('-')) {
          const [start, end] = options.ports.split('-').map(Number);
          scanOptions.startPort = start;
          scanOptions.endPort = end;
        } else {
          scanOptions.ports = options.ports.split(',').map(Number);
        }
      }

      let results;
      if (options.quick) {
        results = await quickScan(host, scanOptions);
      } else {
        results = await scanPorts(host, scanOptions);
      }

      if (spinner) spinner.succeed('Scan completed!');

      if (options.json) {
        console.log(JSON.stringify(results, null, 2));
        return;
      }

      // Display results
      console.log(chalk.bold('\n📊 Scan Results\n'));
      console.log(chalk.gray(`   Total scanned: ${results.totalPorts} ports`));
      console.log(chalk.gray(`   Duration: ${results.duration}ms\n`));

      if (results.openPorts.length > 0) {
        console.log(chalk.bold.green(`✅ Open Ports (${results.openPorts.length}):\n`));
        console.log(chalk.gray('   PORT      SERVICE         BANNER'));
        console.log(chalk.gray('   ────────────────────────────────────────'));
        
        results.openPorts.forEach(port => {
          const portStr = port.port.toString().padEnd(8);
          const serviceStr = port.service.padEnd(15);
          const bannerStr = port.banner ? chalk.gray(port.banner.substring(0, 30)) : chalk.gray('-');
          console.log(`   ${chalk.green(portStr)} ${chalk.yellow(serviceStr)} ${bannerStr}`);
        });
      } else {
        console.log(chalk.yellow('⚠️  No open ports found'));
      }

      console.log(chalk.gray(`\n   Closed: ${results.closedPorts.length} | Filtered: ${results.filteredPorts.length}`));

    } catch (error) {
      if (spinner) spinner.fail('Scan failed!');
      console.error(chalk.red(`\n❌ Error: ${error.message}`));
      process.exit(1);
    }
  });

// ═══════════════════════════════════════════════════════════════
// URL CHECK COMMAND
// ═══════════════════════════════════════════════════════════════
program
  .command('url-check <url>')
  .description('Perform URL security check')
  .option('--headers', 'Headers check only')
  .option('--ssl', 'SSL check only')
  .option('--paths', 'Include sensitive path scanning (slow)')
  .option('--json', 'JSON output format')
  .action(async (url, options) => {
    // Fix URL
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      url = 'https://' + url;
    }

    if (!options.json) {
      console.log(banner);
      console.log(chalk.bold(`\n🌐 URL: ${chalk.cyan(url)}\n`));
    }

    const spinner = options.json ? null : ora('Performing security check...').start();

    try {
      const results = await checkUrl(url, {
        checkHeaders: !options.ssl,
        checkSsl: !options.headers,
        checkRedirectChain: !options.headers && !options.ssl,
        checkPaths: options.paths,
        onProgress: spinner ? (completed, total, message) => {
          spinner.text = message;
        } : null
      });

      if (spinner) spinner.succeed('Check completed!');

      if (options.json) {
        console.log(JSON.stringify(results, null, 2));
        return;
      }

      // Overall Score
      const scoreColor = results.overallScore >= 70 ? 'green' : results.overallScore >= 40 ? 'yellow' : 'red';
      console.log(chalk.bold(`\n📊 Security Score: ${chalk[scoreColor].bold(results.overallScore + '/100')}\n`));

      // Security Headers
      if (results.headers) {
        console.log(chalk.bold('🔒 Security Headers'));
        console.log(chalk.gray(`   Score: ${results.headers.score}%\n`));

        if (results.headers.present.length > 0) {
          console.log(chalk.green('   ✅ Present:'));
          results.headers.present.forEach(h => {
            console.log(chalk.gray(`      • ${h.header}`));
          });
        }

        if (results.headers.missing.length > 0) {
          console.log(chalk.red('\n   ❌ Missing:'));
          results.headers.missing.forEach(h => {
            const severityIcon = h.severity === 'high' ? '🔴' : h.severity === 'medium' ? '🟡' : '🟢';
            console.log(chalk.gray(`      ${severityIcon} ${h.header}`));
            console.log(chalk.gray(`         └─ ${h.recommendation}`));
          });
        }
      }

      // SSL
      if (results.ssl) {
        console.log(chalk.bold('\n🔐 SSL/TLS Certificate'));
        if (results.ssl.valid) {
          console.log(chalk.green('   ✅ Valid'));
          if (results.ssl.certificate) {
            const cert = results.ssl.certificate;
            console.log(chalk.gray(`      Subject: ${cert.subject}`));
            console.log(chalk.gray(`      Issuer: ${cert.issuer}`));
            console.log(chalk.gray(`      Expires: ${cert.validTo.split('T')[0]} (${cert.daysUntilExpiry} days)`));
            if (cert.selfSigned) {
              console.log(chalk.yellow('      ⚠️  Self-signed certificate'));
            }
          }
        } else {
          console.log(chalk.red(`   ❌ Invalid: ${results.ssl.error}`));
        }
      }

      // Redirects
      if (results.redirects && results.redirects.chain.length > 1) {
        console.log(chalk.bold('\n↪️  Redirect Chain'));
        results.redirects.chain.forEach((r, i) => {
          const arrow = i < results.redirects.chain.length - 1 ? '→' : '•';
          console.log(chalk.gray(`   ${arrow} [${r.statusCode}] ${r.url}`));
        });
      }

      // Sensitive Paths
      if (results.sensitivePaths && results.sensitivePaths.found.length > 0) {
        console.log(chalk.bold.red('\n⚠️  Sensitive Files Found!'));
        results.sensitivePaths.found.forEach(p => {
          console.log(chalk.red(`   • ${p.path}`));
        });
      }
      if (results.sensitivePaths && results.sensitivePaths.securityTxt) {
        console.log(chalk.green('\n✓ security.txt found'));
      }

      // Issues
      if (results.issues.length > 0) {
        console.log(chalk.bold('\n⚡ Detected Issues'));
        results.issues.forEach(issue => {
          const icon = issue.severity === 'high' ? '🔴' : issue.severity === 'medium' ? '🟡' : '🟢';
          console.log(chalk.gray(`   ${icon} ${issue.message}`));
        });
      }

    } catch (error) {
      if (spinner) spinner.fail('Check failed!');
      console.error(chalk.red(`\n❌ Error: ${error.message}`));
      process.exit(1);
    }
  });

// ═══════════════════════════════════════════════════════════════
// PASSWORD CHECK COMMAND
// ═══════════════════════════════════════════════════════════════
program
  .command('password-check [password]')
  .description('Perform password security analysis')
  .option('--generate [length]', 'Generate strong password', false)
  .option('--passphrase [words]', 'Generate easy-to-remember passphrase', false)
  .option('--no-hibp', 'Skip Have I Been Pwned check')
  .option('--json', 'JSON output format')
  .action(async (password, options) => {
    if (!options.json) {
      console.log(banner);
      console.log(chalk.gray(`   📊 ${COMMON_PASSWORDS_COUNT} common passwords in local list`));
      console.log(chalk.gray(`   🌐 Have I Been Pwned API integration\n`));
    }

    // Passphrase generation
    if (options.passphrase !== false) {
      const wordCount = typeof options.passphrase === 'string' ? parseInt(options.passphrase) : 4;
      const generated = generatePassphrase(wordCount);

      if (options.json) {
        console.log(JSON.stringify(generated, null, 2));
        return;
      }

      console.log(chalk.bold('\n🔤 Generated Passphrase:\n'));
      console.log(chalk.bold.green(`   ${generated.passphrase}`));
      console.log(chalk.gray(`\n   Length: ${generated.analysis.length}`));
      console.log(chalk.gray(`   Entropy: ${generated.analysis.entropy} bits`));
      console.log(chalk.gray(`   Crack time: ${generated.analysis.crackTime.offline}`));
      console.log(chalk.gray('\n   💡 Easy to remember, hard to crack!'));
      return;
    }

    // Password generation
    if (options.generate !== false) {
      const length = typeof options.generate === 'string' ? parseInt(options.generate) : 16;
      const generated = generateStrongPassword(length);

      if (options.json) {
        console.log(JSON.stringify(generated, null, 2));
        return;
      }

      console.log(chalk.bold('\n🎲 Generated Strong Password:\n'));
      console.log(chalk.bold.green(`   ${generated.password}`));
      console.log(chalk.gray(`\n   Length: ${generated.analysis.length}`));
      console.log(chalk.gray(`   Entropy: ${generated.analysis.entropy} bits`));
      console.log(chalk.gray(`   Crack time: ${generated.analysis.crackTime.offline}`));
      return;
    }

    // Password check
    if (!password) {
      // Interactive mode - read from stdin
      const readline = require('readline');
      const rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout
      });

      process.stdout.write(chalk.cyan('\n🔑 Enter your password: '));
      
      rl.question('', async (input) => {
        rl.close();
        await displayPasswordAnalysis(input, options);
      });
      return;
    }

    await displayPasswordAnalysis(password, options);
  });

async function displayPasswordAnalysis(password, options) {
  const spinner = options.json ? null : ora('Analyzing password...').start();
  
  try {
    const results = await checkPassword(password, { checkHIBPApi: options.hibp !== false });

    if (!results.valid) {
      if (spinner) spinner.fail('Analysis failed');
      console.error(chalk.red(`\n❌ ${results.error}`));
      process.exit(1);
    }

    if (spinner) spinner.succeed('Analysis completed');

    if (options.json) {
      console.log(JSON.stringify(results, null, 2));
      return;
    }

    // Strength indicator
    const strengthBar = '█'.repeat(results.score + 1) + '░'.repeat(4 - results.score);
    const strengthColor = results.strength.color;

    console.log(chalk.bold('\n📊 Password Analysis\n'));
    console.log(`   Strength: ${chalk.hex(strengthColor).bold(strengthBar)} ${chalk.hex(strengthColor).bold(results.strength.label)}`);
    console.log(chalk.gray(`   Score: ${results.score}/4\n`));

    // Character Analysis
    console.log(chalk.bold('🔤 Character Composition'));
    console.log(chalk.gray(`   Length: ${results.length} characters`));
    console.log(chalk.gray(`   Unique: ${results.composition.uniqueChars} characters`));
    console.log(`   ${results.composition.uppercase ? chalk.green('✓') : chalk.red('✗')} Uppercase`);
    console.log(`   ${results.composition.lowercase ? chalk.green('✓') : chalk.red('✗')} Lowercase`);
    console.log(`   ${results.composition.numbers ? chalk.green('✓') : chalk.red('✗')} Numbers`);
    console.log(`   ${results.composition.special ? chalk.green('✓') : chalk.red('✗')} Special characters`);

    // Metrics
    console.log(chalk.bold('\n📈 Security Metrics'));
    console.log(chalk.gray(`   Entropy: ${results.entropy} bits`));
    console.log(chalk.gray(`   Charset size: ${results.composition.charsetSize} characters`));
    console.log(chalk.gray(`   Estimated crack time (GPU): ${results.crackTime.offline}`));
    console.log(chalk.gray(`   Estimated crack time (Online): ${results.crackTime.online}`));

    // Critical Issues
    if (results.issues.isCommon) {
      console.log(chalk.bold.red('\n🚨 CRITICAL WARNING'));
      console.log(chalk.red(`   This password is in the ${results.issues.commonPasswordList} common passwords list!`));
    }

    // Have I Been Pwned results
    if (results.issues.hibpFound) {
      console.log(chalk.bold.red('\n🚨 DATA BREACH WARNING'));
      console.log(chalk.red(`   This password appeared in ${results.issues.hibpCount.toLocaleString()} data breaches!`));
      console.log(chalk.red('   NEVER use this password!'));
    } else if (results.issues.hibpError) {
      console.log(chalk.yellow(`\n⚠️  HIBP API check failed: ${results.issues.hibpError}`));
    } else if (options.hibp !== false) {
      console.log(chalk.green('\n✅ Have I Been Pwned: Password not found in known breaches'));
    }

    if (results.issues.patterns.length > 0) {
      console.log(chalk.bold('\n⚠️  Detected Patterns'));
      results.issues.patterns.forEach(p => {
        const icon = p.severity === 'high' ? '🔴' : p.severity === 'medium' ? '🟡' : '🟢';
        console.log(chalk.gray(`   ${icon} ${p.message}`));
      });
    }

    if (results.issues.feedback) {
      console.log(chalk.yellow(`\n   💡 ${results.issues.feedback}`));
    }

    // Recommendations
    if (results.recommendations.length > 0) {
      console.log(chalk.bold('\n💡 Recommendations'));
      results.recommendations.forEach(r => {
        const icon = r.priority === 'critical' ? '🔴' : r.priority === 'high' ? '🟠' : r.priority === 'medium' ? '🟡' : r.priority === 'tip' ? '💡' : '💚';
        console.log(chalk.gray(`   ${icon} ${r.message}`));
      });
    }
  } catch (error) {
    if (spinner) spinner.fail('Analysis failed');
    console.error(chalk.red(`\n❌ Error: ${error.message}`));
    process.exit(1);
  }
}

// Help customization
program.on('--help', () => {
  console.log('');
  console.log('Examples:');
  console.log('  $ security-scanner port-scan example.com --quick');
  console.log('  $ security-scanner port-scan 192.168.1.1 -p 1-1000');
  console.log('  $ security-scanner url-check https://example.com');
  console.log('  $ security-scanner url-check example.com --paths');
  console.log('  $ security-scanner password-check "MyP@ssw0rd123"');
  console.log('  $ security-scanner password-check --generate 20');
  console.log('  $ security-scanner password-check --passphrase 5');
});

program.parse(process.argv);

// Show help if no arguments
if (!process.argv.slice(2).length) {
  console.log(banner);
  program.outputHelp();
}
