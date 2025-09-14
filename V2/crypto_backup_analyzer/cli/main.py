#!/usr/bin/env python3
"""
User-friendly CLI for Crypto Backup Analyzer
"""

import sys
import json
import argparse
import time
import base64
from datetime import datetime
from pathlib import Path

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).resolve().parents[1]))

from backup.create import create_backup
from backup.restore import restore_backup, RestoreError
from storage.local import DEFAULT_BACKUPS_ROOT, read_metadata
from analyzer.runner import run_experiments, human_bytes

def print_success(message):
    """Print success message with checkmark"""
    print(f"✔ {message}")

def print_error(message):
    """Print error message with X mark"""
    print(f"❌ {message}")

def print_warning(message):
    """Print warning message"""
    print(f"⚠ {message}")

def print_info(message):
    """Print info message"""
    print(f"ℹ {message}")

def format_timestamp(iso_string):
    """Format ISO timestamp to human readable"""
    if not iso_string:
        return "Unknown"
    try:
        dt = datetime.fromisoformat(iso_string.replace('Z', '+00:00'))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except:
        return iso_string

def get_backup_size(backup_id):
    """Calculate total size of a backup"""
    backup_path = DEFAULT_BACKUPS_ROOT / backup_id
    if not backup_path.exists():
        return 0
    
    total_size = 0
    chunks_dir = backup_path / "chunks"
    if chunks_dir.exists():
        for chunk_file in chunks_dir.glob("*.enc.bin"):
            total_size += chunk_file.stat().st_size
    
    metadata_file = backup_path / "metadata.json"
    if metadata_file.exists():
        total_size += metadata_file.stat().st_size
    
    return total_size

def cmd_create(args):
    """Create a new backup"""
    if args.dedup and not args.confirm_dedup:
        print_warning("Dedup mode leaks chunk equality information.")
        if not args.yes:
            response = input("Continue anyway? [y/N]: ")
            if response.lower() != 'y':
                print("Backup cancelled.")
                sys.exit(1)
        args.confirm_dedup = True
    
    files = [str(Path(p).resolve()) for p in args.paths]
    
    # Validate files exist
    for file_path in files:
        if not Path(file_path).exists():
            print_error(f"File not found: {file_path}")
            sys.exit(1)
    
    print(f"Creating backup of {len(files)} file(s)...")
    
    try:
        start_time = time.time()
        res = create_backup(
            files,
            backup_id=args.id,
            chunk_size=args.chunk_size,
            passphrase=args.passphrase,
            passphrase_kdf=args.kdf,
            dedup=args.dedup,
            confirm_dedup=args.confirm_dedup,
            parallel_workers=args.workers,
            chunker=args.chunker,
            avg_chunk_size=args.avg_chunk
        )
        end_time = time.time()
        
        # Calculate backup size and file count
        backup_size = get_backup_size(res['backup_id'])
        total_file_size = sum(Path(f).stat().st_size for f in files)
        
        print_success(f"Backup created: ID={res['backup_id']}")
        print(f"Files: {len(files)}, Size: {human_bytes(total_file_size)}, "
              f"Compressed: {human_bytes(backup_size)}")
        print(f"Time: {end_time - start_time:.2f}s")
        print(f"Metadata stored at {res['metadata_path']}")
        
    except Exception as e:
        print_error(f"Backup failed: {e}")
        sys.exit(2)

def cmd_restore(args):
    """Restore a backup"""
    backup_path = DEFAULT_BACKUPS_ROOT / args.id
    if not backup_path.exists():
        print_error(f"Backup not found: {args.id}")
        sys.exit(1)
    
    output_path = Path(args.output)
    if output_path.exists() and not args.force:
        print_error(f"Output directory exists: {args.output}")
        print("Use --force to overwrite")
        sys.exit(1)
    
    print(f"Restoring backup {args.id} to {args.output}...")
    
    try:
        start_time = time.time()
        report = restore_backup(
            args.id, 
            dest_dir=args.output, 
            passphrase=args.passphrase
        )
        end_time = time.time()
        
        print_success(f"Restored {len(report.get('restored_files', []))} file(s) to {args.output}/")
        print(f"Time: {end_time - start_time:.2f}s")
        
        for file_path in report.get('restored_files', []):
            try:
                file_size = Path(file_path).stat().st_size
                print(f"  {Path(file_path).name} ({human_bytes(file_size)})")
            except:
                print(f"  {Path(file_path).name}")
            
    except RestoreError as e:
        print_error(f"Restore failed: {e}")
        if "hash mismatch" in str(e).lower() or "decryption failed" in str(e).lower():
            print_info("This may indicate data corruption or tampering")
        sys.exit(2)
    except Exception as e:
        print_error(f"Restore failed: {e}")
        sys.exit(2)

def cmd_list(args):
    """List all backups"""
    root = DEFAULT_BACKUPS_ROOT
    if not root.exists():
        print(f"No backups found (directory: {root})")
        return
    
    backups = []
    for backup_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        meta_file = backup_dir / "metadata.json"
        if meta_file.exists():
            try:
                raw_metadata = json.loads(meta_file.read_text())
                backup_id = raw_metadata.get("backup_id", backup_dir.name)
                created = raw_metadata.get("created", "Unknown")
                
                # Try to get dedup info from header
                dedup = False
                header_b64 = raw_metadata.get("header_b64")
                if header_b64:
                    try:
                        header_bytes = base64.b64decode(header_b64)
                        header_info = json.loads(header_bytes.decode('utf-8'))
                        dedup = header_info.get("dedup", False)
                    except:
                        pass
                
                backup_size = get_backup_size(backup_id)
                
                # Count chunks for approximate file count
                chunks_dir = backup_dir / "chunks"
                chunk_count = 0
                if chunks_dir.exists():
                    chunk_count = len(list(chunks_dir.glob("*.enc.bin")))
                
                backups.append({
                    'id': backup_id,
                    'created': created,
                    'chunks': chunk_count,
                    'size': backup_size,
                    'dedup': dedup
                })
            except Exception:
                backups.append({
                    'id': backup_dir.name,
                    'created': 'Unknown',
                    'chunks': '?',
                    'size': 0,
                    'dedup': '?'
                })
    
    if not backups:
        print("No backups found")
        return
    
    # Print header
    print(f"{'ID':<12} {'Created':<20} {'Chunks':<7} {'Size':<10} {'Dedup':<6}")
    print("-" * 60)
    
    # Print backups
    for backup in backups:
        created_str = format_timestamp(backup['created'])[:19]  # Truncate for display
        dedup_str = "Yes" if backup['dedup'] else "No"
        print(f"{backup['id']:<12} {created_str:<20} {backup['chunks']:<7} "
              f"{human_bytes(backup['size']):<10} {dedup_str:<6}")

def cmd_inspect(args):
    """Inspect a specific backup"""
    backup_path = DEFAULT_BACKUPS_ROOT / args.id
    if not backup_path.exists():
        print_error(f"Backup not found: {args.id}")
        sys.exit(1)
    
    meta_file = backup_path / "metadata.json"
    if not meta_file.exists():
        print_error(f"Metadata not found for backup: {args.id}")
        sys.exit(1)
    
    try:
        # Read raw metadata (encrypted)
        raw_metadata = json.loads(meta_file.read_text())
        
        print(f"Backup ID: {args.id}")
        print(f"Created: {format_timestamp(raw_metadata.get('created', 'Unknown'))}")
        
        # Try to get basic info from header if available
        header_b64 = raw_metadata.get("header_b64")
        if header_b64:
            try:
                header_bytes = base64.b64decode(header_b64)
                header_info = json.loads(header_bytes.decode('utf-8'))
                print(f"Dedup: {'Yes' if header_info.get('dedup', False) else 'No'}")
                print(f"Version: {header_info.get('version', 'Unknown')}")
            except:
                print(f"Dedup: Unknown")
                print(f"Version: Unknown")
        
        # If passphrase provided, try to decrypt metadata for detailed info
        if args.passphrase:
            try:
                from backup.restore import restore_backup
                # This is a bit of a hack - we'll try to start a restore to get the decrypted metadata
                # but catch the error when it tries to create files
                import tempfile
                with tempfile.TemporaryDirectory() as temp_dir:
                    try:
                        report = restore_backup(args.id, dest_dir=temp_dir, passphrase=args.passphrase)
                        # If we get here, the backup was successfully restored to temp
                        # We can get file info from the report
                        files = report.get('files', [])
                        print(f"\nFiles ({len(files)}):")
                        total_chunks = 0
                        for file_info in files:
                            file_size = file_info.get('size', 0)
                            # Estimate chunks based on file size and default chunk size
                            chunk_size = 64 * 1024  # Default chunk size
                            estimated_chunks = max(1, (file_size + chunk_size - 1) // chunk_size)
                            total_chunks += estimated_chunks
                            print(f"  {file_info['path']} ({human_bytes(file_size)}, ~{estimated_chunks} chunks)")
                        
                        print(f"\nStorage estimate:")
                        print(f"  Estimated total chunks: {total_chunks}")
                    except Exception as restore_error:
                        print(f"\nDetailed metadata requires passphrase decryption")
                        print(f"Use: backup inspect {args.id} --passphrase YOUR_PASSPHRASE")
            except ImportError:
                print(f"\nDetailed inspection not available")
        else:
            print(f"\nFor detailed file information, provide passphrase:")
            print(f"  backup inspect {args.id} --passphrase YOUR_PASSPHRASE")
        
        # Count actual chunk files
        chunks_dir = backup_path / "chunks"
        actual_chunks = 0
        if chunks_dir.exists():
            actual_chunks = len(list(chunks_dir.glob("*.enc.bin")))
        
        backup_size = get_backup_size(args.id)
        print(f"\nStorage:")
        print(f"  Chunk files on disk: {actual_chunks}")
        print(f"  Total backup size: {human_bytes(backup_size)}")
        
    except json.JSONDecodeError:
        print_error("Invalid metadata format")
        sys.exit(1)
    except Exception as e:
        print_error(f"Failed to read metadata: {e}")
        sys.exit(1)

def cmd_analyze(args):
    """Run benchmark analysis"""
    if not Path("experiments/example_matrix.json").exists():
        print_error("Benchmark matrix not found: experiments/example_matrix.json")
        print_info("Run from the project root directory")
        sys.exit(1)
    
    output_file = args.output or "results/cli_benchmark.csv"
    matrix_file = args.matrix or "experiments/example_matrix.json"
    
    print(f"Running benchmark analysis...")
    print(f"Matrix: {matrix_file}")
    print(f"Output: {output_file}")
    print(f"Repeats: {args.repeats}, Warmups: {args.warmups}")
    
    try:
        start_time = time.time()
        run_experiments(
            matrix_file, 
            output_file, 
            warmups=args.warmups, 
            repeats=args.repeats, 
            cleanup=args.cleanup
        )
        end_time = time.time()
        
        print_success(f"Benchmark completed in {end_time - start_time:.1f}s")
        print(f"Results saved to: {output_file}")
        
        if args.plots:
            try:
                from analyzer.plots import plot_all
                plots_dir = args.plots_dir or "plots"
                plot_all(output_file, plots_dir)
                print_success(f"Plots generated in: {plots_dir}")
            except ImportError:
                print_warning("Plotting requires matplotlib and pandas")
                print("Install with: pip install matplotlib pandas")
        
    except Exception as e:
        print_error(f"Benchmark failed: {e}")
        sys.exit(2)

def build_parser():
    """Build the argument parser"""
    parser = argparse.ArgumentParser(
        prog="backup",
        description="Crypto Backup Analyzer - Secure file backup with encryption"
    )
    
    subparsers = parser.add_subparsers(dest="command", required=True, help="Available commands")
    
    # Create command
    create_parser = subparsers.add_parser("create", help="Create a new backup")
    create_parser.add_argument("paths", nargs="+", help="Files or directories to backup")
    create_parser.add_argument("--id", help="Custom backup ID (auto-generated if not specified)")
    create_parser.add_argument("--passphrase", help="Encryption passphrase")
    create_parser.add_argument("--chunk-size", type=int, default=64*1024, help="Chunk size in bytes (default: 64KB)")
    create_parser.add_argument("--dedup", action="store_true", help="Enable deduplication")
    create_parser.add_argument("--confirm-dedup", action="store_true", help="Confirm dedup security implications")
    create_parser.add_argument("--kdf", choices=["pbkdf2", "argon2"], default="pbkdf2", help="Key derivation function")
    create_parser.add_argument("--workers", type=int, default=1, help="Number of parallel workers")
    create_parser.add_argument("--chunker", choices=["fixed", "cdc"], default="fixed", help="Chunking algorithm")
    create_parser.add_argument("--avg-chunk", type=int, default=64*1024, help="Average chunk size for CDC")
    create_parser.add_argument("--yes", "-y", action="store_true", help="Answer yes to all prompts")
    create_parser.set_defaults(func=cmd_create)
    
    # Restore command
    restore_parser = subparsers.add_parser("restore", help="Restore a backup")
    restore_parser.add_argument("id", help="Backup ID to restore")
    restore_parser.add_argument("output", help="Output directory")
    restore_parser.add_argument("--passphrase", help="Decryption passphrase")
    restore_parser.add_argument("--force", action="store_true", help="Overwrite existing output directory")
    restore_parser.set_defaults(func=cmd_restore)
    
    # List command
    list_parser = subparsers.add_parser("list", help="List all backups")
    list_parser.set_defaults(func=cmd_list)
    
    # Inspect command
    inspect_parser = subparsers.add_parser("inspect", help="Inspect backup metadata")
    inspect_parser.add_argument("id", help="Backup ID to inspect")
    inspect_parser.add_argument("--passphrase", help="Passphrase to decrypt detailed metadata")
    inspect_parser.set_defaults(func=cmd_inspect)
    
    # Analyze command
    analyze_parser = subparsers.add_parser("analyze", help="Run benchmark analysis")
    analyze_parser.add_argument("--matrix", help="Experiment matrix file (default: experiments/example_matrix.json)")
    analyze_parser.add_argument("--output", help="Output CSV file (default: results/cli_benchmark.csv)")
    analyze_parser.add_argument("--repeats", type=int, default=3, help="Number of measurement repeats")
    analyze_parser.add_argument("--warmups", type=int, default=1, help="Number of warmup runs")
    analyze_parser.add_argument("--cleanup", action="store_true", default=True, help="Clean up backup files after benchmark")
    analyze_parser.add_argument("--no-cleanup", dest="cleanup", action="store_false", help="Keep backup files after benchmark")
    analyze_parser.add_argument("--plots", action="store_true", help="Generate plots after analysis")
    analyze_parser.add_argument("--plots-dir", default="plots", help="Directory for generated plots")
    analyze_parser.set_defaults(func=cmd_analyze)
    
    return parser

def main(argv=None):
    """Main entry point"""
    parser = build_parser()
    args = parser.parse_args(argv)
    
    try:
        args.func(args)
    except KeyboardInterrupt:
        print("\nOperation cancelled by user")
        sys.exit(130)
    except Exception as e:
        print_error(f"Unexpected error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
