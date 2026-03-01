use std::{
    fs::{File, metadata, read_dir},
    io::{self, BufReader, Read},
    path::Path,
};

use clap::Parser;
use ring::digest::{Context, SHA256, digest};

#[derive(Parser, Debug)]
struct Cli {
    locations: Vec<String>,
}

fn main() {
    let cli = Cli::parse();

    sha_files(&cli.locations);
}

fn process_dir(dir_name: &str) {
    let dir = match read_dir(dir_name) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("{dir_name}: {}", err);
            return;
        }
    };

    for entry in dir {
        let entry = entry.unwrap();

        let meta = entry.metadata().unwrap();
        if meta.is_dir() {
            process_dir(entry.path().to_str().unwrap());
        } else if meta.is_file() {
            process_file(entry.path().to_str().unwrap());
        }
    }
}

fn sha_files(locations: &[String]) {
    for loc in locations {
        let meta = match metadata(&loc) {
            Ok(meta) => meta,
            Err(err) => {
                eprintln!("{loc}: {}", err);
                continue;
            }
        };

        if meta.is_file() {
            process_file(loc);
        } else if meta.is_dir() {
            process_dir(loc);
        }
    }
}

fn process_file(loc: &str) {
    let dig = match sha_file(&loc) {
        Ok(dig) => dig,
        Err(err) => {
            eprintln!("{loc}: {}", err);
            return;
        }
    };

    for b in dig {
        print!("{:02X}", b);
    }
    println!(": {loc}");
}

fn sha_file(loc: &str) -> io::Result<[u8; 32]> {
    const BUFFER_SIZE: usize = 1024 * 512;

    let mut reader = BufReader::new(File::open(loc)?);
    let mut context = Context::new(&SHA256);

    let mut buffer = [0u8; BUFFER_SIZE];

    while let Ok(read) = reader.read(&mut buffer) {
        if read == 0 {
            break;
        }

        context.update(&buffer[..read]);
    }

    let digest = context.finish();

    let digest: [u8; 32] = digest.as_ref().try_into().unwrap();

    Ok(digest)
}
