use std::{env, process::Command, path::Path, fs::{self, File}, io::{Cursor, Write}};
use serde::{Deserialize, Serialize};
use clap::{Parser, Subcommand};
use anyhow::{Context, Result};
use directories::UserDirs;
use reqwest::Client;

#[cfg(target_os = "windows")]
use winreg::{enums::*, RegKey};

// Embed the default config into the binary
const DEFAULT_CONFIG_JSON: &str = r#"{
    "tools": [
        { "name": "ripgrep", "url": "https://github.com/BurntSushi/ripgrep" },
        { "name": "dnSpy", "url": "https://github.com/dnSpyEx/dnSpy" },
        { "name": "x64dbg", "url": "https://github.com/x64dbg/x64dbg" },
        { "name": "ghidra", "url": "https://github.com/NationalSecurityAgency/ghidra" },
        { "name": "Detect-It-Easy", "url": "https://github.com/horsicq/Detect-It-Easy" },
        { "name": "mal_unpack", "url": "https://github.com/hasherezade/mal_unpack" },
        { "name": "pe-bear", "url": "https://github.com/hasherezade/pe-bear" },
        { "name": "CyberChef", "url": "https://github.com/gchq/CyberChef" },
        { "name": "stringsifter", "url": "https://github.com/mandiant/stringsifter" },
        { "name": "qiling", "url": "https://github.com/qilingframework/qiling" },
        { "name": "speakeasy", "url": "https://github.com/mandiant/speakeasy" },
        { "name": "flare-floss", "url": "https://github.com/mandiant/flare-floss" }
    ]
}"#;

#[derive(Parser)]
#[command(name = "matpm")]
#[command(about = "Malware Analysis Tool Package Manager", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Install a specific tool by Git URL
    Install {
        /// The GitHub URL of the tool
        git_url: String,
    },
    /// Upgrade all installed tools to the latest version
    Upgrade,
    /// Add currently installed tools to the config and sync to GitHub
    Update,
    /// List all configured tools and their status
    List,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct ToolConfig {
    name: String,
    url: String,
    #[serde(default)]
    current_version: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Config {
    tools: Vec<ToolConfig>,
}

#[derive(Deserialize, Debug)]
struct GithubRelease {
    tag_name: String,
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize, Debug)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let client = Client::builder().user_agent("matpm-agent").build()?;
    
    // Setup paths
    let user_dirs = UserDirs::new().context("Could not find user directories")?;
    let tools_dir = user_dirs.document_dir()
        .context("No Documents dir")?
        .join("tools");
    
    let config_path = tools_dir.join("matpm_config.json");

    // Ensure tools directory exists
    fs::create_dir_all(&tools_dir)?;

    // Load or Create Config
    let mut config = load_config(&config_path)?;

    match cli.command {
        Commands::Install { git_url } => {
            println!("[*] Attempting to install from: {}", git_url);
            install_tool(&client, &git_url, &tools_dir, &mut config).await?;
            save_config(&config, &config_path)?;
        }
        Commands::Upgrade => {
            println!("[*] Checking for updates...");
            for tool in &mut config.tools {
                println!("[>] Checking {}", tool.name);
                // Logic to re-run install/update would go here
                // For brevity, we re-trigger the install logic which handles version checks
                install_tool(
                    &client, 
                    &tool.url, 
                    &tools_dir, 
                    &mut Config {
                        tools: vec![ToolConfig { // dummy to hold state
                        name: tool.name.clone(),
                        url: tool.url.clone(),
                        current_version: tool.current_version.clone()
                    }]
                }).await?; // Note: Real implementation requires better mutability handling
            }
            save_config(&config, &config_path)?;
        }
        Commands::Update => {
            println!("[*] syncing config to GitHub...");
            save_config(&config, &config_path)?;
            sync_git_config(&tools_dir)?;
        }
        Commands::List => {
            println!("[*] Configured Tools:");
            println!("{:<20} | {:<15} | {}", "Name", "Status", "URL");
            println!("{:-<20}-+-{:-<15}-+-{:-<40}", "", "", "");
            for tool in config.tools {
                let status = if tool.current_version.is_some() { "Installed" } else { "Not Installed" };
                println!("{:<20} | {:<15} | {}", tool.name, status, tool.url);
            }
        }
    }

    Ok(())
}

// --- Core Logic Functions ---

async fn install_tool(client: &Client, url: &str, install_base: &Path, config: &mut Config) -> Result<()> {
    let repo_name = url.split('/').last().unwrap_or("unknown_tool").replace(".git", "");
    let install_path = install_base.join(&repo_name);
    
    // 1. Try to fetch GitHub Releases
    // API URL: https://api.github.com/repos/{owner}/{repo}/releases/latest
    let api_url = url.replace("github.com", "api.github.com/repos") + "/releases/latest";
    
    match client.get(&api_url).send().await {
        Ok(resp) => {
            if resp.status().is_success() {
                let release: GithubRelease = resp.json().await?;
                println!("[+] Found release: {}", release.tag_name);

                // 2. Detect Architecture and Find Asset
                let target_arch = detect_architecture();
                let asset = release.assets.iter().find(|a| a.name.contains(&target_arch));

                if let Some(asset) = asset {
                    println!("[+] Found compatible asset: {}", asset.name);
                    download_and_extract(client, &asset.browser_download_url, &install_path).await?;
                } else {
                    println!("[!] No compatible binary found. Falling back to git clone.");
                    git_clone(url, &install_path)?;
                }

                // Update Config State
                update_config_entry(config, &repo_name, url, Some(release.tag_name));
            } else {
                println!("[!] No release found (or private repo). Cloning...");
                git_clone(url, &install_path)?;
                update_config_entry(config, &repo_name, url, None);
            }
        }
        Err(_) => {
            println!("[!] Network error checking releases. Cloning...");
            git_clone(url, &install_path)?;
        }
    }

    // 3. Add to PATH (Persistently)
    add_to_path(&install_path)?;

    Ok(())
}

fn detect_architecture() -> String {
    let os = env::consts::OS;
    let arch = env::consts::ARCH;
    
    // Normalize for common GitHub release naming conventions
    match (os, arch) {
        ("linux", "x86_64") => "linux-amd64".to_string(),
        ("linux", "aarch64") => "linux-arm64".to_string(),
        ("macos", "x86_64") => "darwin-amd64".to_string(),
        ("macos", "aarch64") => "darwin-arm64".to_string(), // Apple Silicon
        ("windows", "x86_64") => "windows-amd64".to_string(),
        _ => format!("{}-{}", os, arch),
    }
}

async fn download_and_extract(client: &Client, url: &str, target_dir: &Path) -> Result<()> {
    println!("[*] Downloading {}...", url);
    let response = client.get(url).send().await?;
    let bytes = response.bytes().await?;
    
    fs::create_dir_all(target_dir)?;

    // Simple detection of archive type by extension
    if url.ends_with(".zip") {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
        archive.extract(target_dir)?;
    } else if url.ends_with(".tar.gz") || url.ends_with(".tgz") {
        let tar = flate2::read::GzDecoder::new(Cursor::new(bytes));
        let mut archive = tar::Archive::new(tar);
        archive.unpack(target_dir)?;
    } else {
        println!("[!] Unknown archive format. Saving as raw file.");
        let fname = url.split('/').last().unwrap_or("downloaded_file");
        let mut file = File::create(target_dir.join(fname))?;
        file.write_all(&bytes)?;
    }
    
    println!("[+] Extracted to {:?}", target_dir);
    Ok(())
}

fn git_clone(url: &str, path: &Path) -> Result<()> {
    if path.exists() {
        println!("[*] Repo exists, pulling latest...");
        Command::new("git").current_dir(path).arg("pull").status()?;
    } else {
        println!("[*] Cloning repo...");
        Command::new("git").arg("clone").arg(url).arg(path).status()?;
    }
    Ok(())
}

fn update_config_entry(config: &mut Config, name: &str, url: &str, version: Option<String>) {
    if let Some(tool) = config.tools.iter_mut().find(|t| t.name == name) {
        tool.current_version = version;
    } else {
        config.tools.push(ToolConfig {
            name: name.to_string(),
            url: url.to_string(),
            current_version: version,
        });
    }
}

// --- Config & Sync ---

fn load_config(path: &Path) -> Result<Config> {
    if path.exists() {
        let content = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&content)?)
    } else {
        // Load default embedded config
        let config: Config = serde_json::from_str(DEFAULT_CONFIG_JSON)?;
        Ok(config)
    }
}

fn save_config(config: &Config, path: &Path) -> Result<()> {
    let content = serde_json::to_string_pretty(config)?;
    fs::write(path, content)?;
    Ok(())
}

fn sync_git_config(tools_dir: &Path) -> Result<()> {
    // Assumes the tools_dir (Documents/tools) is initialized as a git repo
    // and linked to the user's GitHub.
    
    // Check if .git exists
    if !tools_dir.join(".git").exists() {
        println!("[!] Documents/tools is not a git repository.");
        println!("[!] Please run 'git init' and 'git remote add origin <your-repo>' in that folder manually first.");
        return Ok(());
    }

    Command::new("git").current_dir(tools_dir).args(&["add", "matpm_config.json"]).status()?;
    Command::new("git").current_dir(tools_dir).args(&["commit", "-m", "Update matpm config"]).status()?;
    
    println!("[*] Pushing to remote...");
    let status = Command::new("git").current_dir(tools_dir).args(&["push"]).status()?;
    
    if status.success() {
        println!("[+] Config synced successfully.");
    } else {
        println!("[!] Git push failed. Check your credentials.");
    }
    
    Ok(())
}

fn add_to_path(path: &Path) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (env, _) = hkcu.create_subkey("Environment")?;
        let current_path: String = env.get_value("Path").unwrap_or_default();

        if !current_path.split(';').any(|p| Path::new(p) == path) {
            let new_path = if current_path.is_empty() {
                path.to_string_lossy().to_string()
            } else {
                format!("{};{}", current_path, path.to_string_lossy())
            };
            env.set_value("Path", &new_path)?;
            println!("[+] Added {} to User PATH. Please restart your terminal.", path.display());
        } else {
            println!("[*] Path already in environment.");
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        // Modifying PATH permanently is complex. 
        // Safer approach: Check shell and append to RC file if not present.
        
        let path_str = path.to_string_lossy();
        let shell = env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string());
        let home = env::var("HOME").unwrap_or_default();
        
        let rc_file = if shell.contains("zsh") {
            format!("{}/.zshrc", home)
        } else {
            format!("{}/.bashrc", home)
        };

        let export_cmd = format!("\nexport PATH=\"$PATH:{}\"", path_str);

        // Check if file exists, if not create it
        if !Path::new(&rc_file).exists() {
             File::create(&rc_file)?;
        }

        if let Ok(contents) = fs::read_to_string(&rc_file) {
            if !contents.contains(&path_str.to_string()) {
                println!("[*] Appending tool path to {}", rc_file);
                let mut file = fs::OpenOptions::new().append(true).open(&rc_file)?;
                writeln!(file, "{}", export_cmd)?;
                println!("[!] Please run 'source {}' to update current session.", rc_file);
            }
        }
    }

    Ok(())
}