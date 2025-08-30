# File Type Identification Tool

A Python-based cybersecurity tool that accurately identifies file types using **libmagic** and **python-magic**, focusing on detecting file type mismatches and potential security threats through binary signature analysis rather than relying on file extensions alone.

## 📸 Application Overview

![File Type Identification Tool Interface](Project1_File_Type_Detection/Demo_Files/image.png)
![File Type Identification Tool Interface video](Project1_File_Type_Detection/Demo_Files/Video Presentation File Type Identification Tool .mp4)

The tool features an intuitive GUI interface that displays scan results in a comprehensive table format, highlighting suspicious files and mismatches for easy identification of potential security threats.

## 🛡️ Project Overview

This tool is designed for **cybersecurity applications**, including:
- **Malware Detection**: Identify executables disguised as innocent file types
- **Digital Forensics**: Validate file integrity and detect tampering
- **Secure File Handling**: Ensure files match their claimed types before processing

The tool uses **magic numbers and binary signatures** to classify files, making it resistant to simple extension-based deception techniques commonly used in malware distribution.

## ✨ Key Features

- **Accurate File Type Detection**: Uses libmagic for precise file type identification
- **Extension Mismatch Detection**: Identifies files where extension doesn't match actual content
- **Suspicious File Detection**: Flags potentially malicious files (executables disguised as images, etc.)
- **GUI Interface**: User-friendly Tkinter-based interface for both single files and folder scanning
- **Multithreaded Scanning**: Efficient folder scanning with configurable thread pool
- **Export Capabilities**: Results can be exported to CSV or JSON formats
- **Comprehensive Logging**: Detailed logging system for audit trails and debugging
- **Cross-Platform Support**: Works on Linux, macOS, and Windows (with proper setup)

## 🚀 Technologies & Dependencies

### Core Technologies
- **Python 3.x** (3.7+ recommended)
- **python-magic** - Python bindings for libmagic
- **libmagic** - The underlying C library for file type detection
- **Tkinter** - GUI framework (included with Python)

### Required Python Libraries
```bash
pip install python-magic
```

### System Dependencies

#### Linux (Ubuntu/Debian)
```bash
sudo apt-get update
sudo apt-get install libmagic1 libmagic-dev python3-magic
```

#### macOS
```bash
brew install libmagic
```

#### Windows
For Windows users, additional setup is required:
```bash
# Install python-magic-bin (includes libmagic binaries)
pip install python-magic-bin
```

## 📦 Installation

### Method 1: Direct Installation

1. **Clone or download the project files**
2. **Install system dependencies** (see above)
3. **Install Python dependencies**:
   ```bash
   pip install python-magic
   ```
4. **Run the application**:
   ```bash
   python Scanner.py
   ```

### Method 2: Using Virtual Environment (Recommended)

```bash
# Create virtual environment
python -m venv file_type_scanner
source file_type_scanner/bin/activate  # On Windows: file_type_scanner\Scripts\activate

# Install dependencies
pip install python-magic

# Run the application
python Scanner.py
```

### Method 3: Docker (Optional)

Create a `Dockerfile`:
```dockerfile
FROM python:3.9-slim

RUN apt-get update && apt-get install -y \
    libmagic1 \
    libmagic-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
CMD ["python", "Scanner.py"]
```

## 🎯 Usage

### GUI Mode (Default)
Simply run the scanner to launch the graphical interface:
```bash
python Scanner.py
```

### GUI Features
1. **Select File**: Scan a single file and view detailed results
2. **Select Folder**: Recursively scan all files in a directory
3. **Export Results**: Save scan results to CSV or JSON format
4. **Real-time Progress**: View scanning progress and status updates

### Command Line Integration
The scanner can be easily extended for command-line usage by importing the core classes:

```python
from Scanner import FileTypeScanner

scanner = FileTypeScanner()
result = scanner.scan_file("/path/to/suspicious/file.jpg")
print(f"Status: {result.status}")
print(f"Detected Type: {result.detected_type}")
if result.suspicious:
    print(f"WARNING: {result.suspicious}")
```

## 🔍 Detection Capabilities

### File Type Categories
The tool can detect and classify:
- **Images**: JPEG, PNG, GIF, BMP, TIFF, WebP
- **Documents**: PDF, DOC, DOCX, XLS, XLSX, PPT, PPTX
- **Archives**: ZIP, RAR, 7Z, TAR, GZ
- **Executables**: PE32, ELF, Mach-O, DOS executables
- **Scripts**: Python, JavaScript, Shell scripts, Perl
- **Media**: MP3, MP4, AVI, WAV, MKV
- **Text Files**: Plain text, HTML, XML, CSS

### Suspicious File Detection
The tool specifically looks for:
- **Executables disguised as images** (e.g., `photo.jpg` that's actually a `.exe`)
- **Scripts disguised as documents** (e.g., `document.pdf` that's actually a Python script)
- **Polymorphic files** with inconsistent signatures

## 📊 Output Formats

### CSV Export
```csv
File Path,Extension,Detected Type,Status,Suspicious
/path/to/file.jpg,jpg,JPEG image data,OK,
/path/to/malware.jpg,jpg,PE32 executable,Mismatch,executable disguised as image
```

### JSON Export
```json
[
  {
    "File Path": "/path/to/file.jpg",
    "Extension": "jpg",
    "Detected Type": "JPEG image data",
    "Status": "OK",
    "Suspicious": ""
  },
  {
    "File Path": "/path/to/malware.jpg", 
    "Extension": "jpg",
    "Detected Type": "PE32 executable",
    "Status": "Mismatch",
    "Suspicious": "executable disguised as image"
  }
]
```

## ⚙️ Configuration

### Customizable Parameters

Edit the following constants in `Scanner.py`:

```python
# Performance tuning
MAX_WORKERS = 8  # Number of scanning threads

# Logging configuration
LOG_FILE = "scan_log.txt"

# Custom suspicious signatures
SUSPICIOUS_SIGNATURES = {
    "executable disguised as image": ["executable", "PE32", "MS-DOS"],
    "script disguised as image": ["script", "python", "javascript"],
    # Add custom signatures here
}
```

### Adding Custom File Type Mappings

Extend the `ext_type_map` dictionary in the `compare_extension_vs_type` function:

```python
ext_type_map = {
    'custom_ext': ['custom_type_signature'],
    # Add more mappings as needed
}
```

## 🔧 Troubleshooting

### Common Issues

#### 1. "python-magic library not found"
**Solution**: Install python-magic and system dependencies
```bash
# Linux
sudo apt-get install libmagic1 libmagic-dev
pip install python-magic

# macOS  
brew install libmagic
pip install python-magic

# Windows
pip install python-magic-bin
```

#### 2. "Magic library not working properly"
**Solution**: Verify libmagic installation
```bash
python -c "import magic; print(magic.Magic().from_file('/etc/passwd'))"
```

#### 3. Permission Denied Errors
**Solution**: Run with appropriate permissions or check file access rights
```bash
# Check file permissions
ls -la suspicious_file.jpg

# Run with sudo if needed (use cautiously)
sudo python Scanner.py
```

#### 4. GUI Not Displaying
**Solution**: Ensure Tkinter is installed
```bash
# Test Tkinter installation
python -c "import tkinter; print('Tkinter is available')"

# If missing, install tkinter (Linux)
sudo apt-get install python3-tk
```

## 📈 Performance Optimization

### For Large Directories
- Adjust `MAX_WORKERS` based on your system capabilities
- Monitor memory usage during large scans
- Use SSD storage for better I/O performance

### Memory Management
The tool processes files sequentially to avoid memory issues with large files. For extremely large files, consider implementing streaming detection.

## 🛡️ Security Considerations

### Safe Scanning Practices
1. **Isolated Environment**: Run scans in isolated environments when analyzing suspicious files
2. **Read-Only Access**: The tool only reads files, never modifies them
3. **Logging**: All scan activities are logged for audit purposes
4. **Error Handling**: Robust error handling prevents crashes from malformed files

### Cybersecurity Applications
- **Email Attachment Scanning**: Validate attachments before opening
- **Download Verification**: Verify downloaded files match expected types
- **System Monitoring**: Regular scans of critical directories
- **Incident Response**: Forensic analysis of potentially compromised systems

## 📝 Logging

All scanning activities are logged to `scan_log.txt` with the following format:
```
2025-01-15 10:30:45,123 - INFO - Scanned: /path/to/file.jpg | Extension: jpg | Detected: JPEG image data | Status: OK
2025-01-15 10:30:46,456 - WARNING - Scanned: /path/to/malware.jpg | Extension: jpg | Detected: PE32 executable | Status: Mismatch | WARNING: Suspicious file detected (executable disguised as image)
```

## 🤝 Contributing

### Development Setup
1. Fork the repository
2. Create a virtual environment
3. Install development dependencies
4. Make your changes
5. Test thoroughly with various file types
6. Submit a pull request

### Testing Guidelines
- Test with various legitimate file types
- Test with known file type mismatches
- Test with large directories (1000+ files)
- Verify GUI responsiveness during long scans

## 📄 License

This project is designed for educational and cybersecurity research purposes. Please ensure compliance with local laws and regulations when scanning files, especially in corporate or forensic environments.

## 📞 Support

For issues, questions, or contributions:
1. Check the troubleshooting section above
2. Review the log file (`scan_log.txt`) for detailed error messages
3. Ensure all dependencies are properly installed
4. Test with a simple file first to verify the installation

## 🔮 Future Enhancements

- **YARA Rule Integration**: Support for custom malware detection rules
- **Hash-based Detection**: MD5/SHA256 comparison against known threat databases
- **Network Scanning**: Remote file type verification
- **API Interface**: REST API for integration with other security tools
- **Machine Learning**: AI-powered anomaly detection for unknown threats
- **Real-time Monitoring**: File system monitoring for automatic threat detection

---

**⚠️ Security Notice**: This tool is designed for legitimate security research and system administration. Always ensure you have proper authorization before scanning files that don't belong to you.