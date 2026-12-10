      Python Windows Log Analyzer
      
      A Python-based Windows Event Log Analyzer that reads, converts, parses, and analyzes Windows Event Logs (.evtx) to identify potentially suspicious activities and security-related events.
      
      📌 Project Overview
      
      The Python Windows Log Analyzer is designed to analyze Windows Event Logs and detect suspicious activities that may indicate potential security incidents.
      
      It processes Windows Event Log files, extracts relevant event information, identifies suspicious patterns, and generates reports to support security monitoring and investigation.
      
      🎯 Project Objectives
      Convert Windows Event Log (.evtx) files into CSV format.
      Parse and extract important information from Windows events.
      Detect suspicious activities using predefined detection rules.
      Identify potentially security-related events.
      Generate detection reports in CSV format.
      Support further investigation through detailed reports.
      
      📂 Project Structure
      
      python-windows-log-analyzer/
      │
      ├── main.py
      ├── requirements.txt
      │
      ├── data/
      │   ├── security_logs.evtx
      │   └── windows_events.csv
      │
      ├── src/
      │   ├── __init__.py
      │   ├── evtx_converter.py
      │   ├── parser.py
      │   ├── detection.py
      │   └── report.py
      │
      ├── reports/
      │   ├── detection_report.csv
      │   └── investigation_reports/
      
      
      🛠️ Technologies Used
      
      Python – Main programming language.
      Windows Event Logs (EVTX) – Source of Windows security event data.
      CSV – Structured storage of extracted event information.
      Python Libraries – For event log processing, parsing, and report generation.
      
      ⚙️ Installation and Setup
      1. Clone the Repository
      bash
      git clone https://github.com/Ezhil-unlucky07/Python-Windows-log-Analyzer/
      
      
      Navigate to the project directory:
      
      bash
      cd python-windows-log-analyzer
      
      2. Create a Virtual Environment
      
      Create an isolated Python environment:
      
      bash
      python -m venv venv
      
      3. Activate the Virtual Environment
      
      Windows:
      
      bash
      venv\Scripts\activate
      
      4. Install Dependencies
      
      Install the required Python packages:
      
      bash
      pip install -r requirements.txt
      
      🚀 How to Run the Project
      
      After installing the dependencies, execute the main Python file:
      
      bash
      python main.py
      
      
      The application will process the available Windows Event Log data and generate detection reports based on the implemented detection logic.
      
      📁 Module Description
      
      File	Description
      main.py	Main entry point that coordinates the analysis workflow.
      evtx_converter.py	Converts EVTX log files into CSV format.
      parser.py	Extracts and processes relevant Windows event information.
      detection.py	Identifies potentially suspicious events using detection rules.
      report.py	Generates CSV detection reports and investigation reports.
      requirements.txt	Contains the required Python dependencies.
      
      📊 Input Data
      
      The project uses Windows Event Log data as input.
      
      Input directory:
      
      data/
      ├── security_logs.evtx
      └── windows_events.csv
      
      security_logs.evtx – Original Windows Security Event Log file.
      windows_events.csv – Converted event data used for analysis.
      
      📄 Output Reports
      
      The generated reports are stored in the reports/ directory.
      
      reports/
      ├── detection_report.csv
      └── investigation_reports/
      
      detection_report.csv – Contains events identified by the detection rules.
      investigation_reports/ – Stores additional reports for security investigation.
      
      🔍 Analysis Workflow
      
      The application follows this general workflow:
      
      Input: Load Windows Event Log (.evtx) files.
      Conversion: Convert EVTX files into CSV format.
      Parsing: Extract relevant event fields and information.
      Detection: Apply predefined rules to identify suspicious activities.
      Reporting: Generate detection and investigation reports.
      text
      EVTX Log File
            |
            v
      EVTX Converter
            |
            v
      CSV Event Data
            |
            v
      Event Parser
            |
            v
      Detection Engine
            |
            v
      Report Generator
            |
            v
      Detection Reports
      
      🔐 Security Use Cases
      
      This project can be extended to support security monitoring and investigation use cases, such as:
      
      Monitoring suspicious login activities.
      Identifying repeated failed login attempts.
      Detecting unusual account activity.
      Monitoring account creation and modification events.
      Identifying potentially suspicious security-related events.
      
      Note: Detection capabilities depend on the event data available and the rules implemented in detection.py.
      
      📌 Future Enhancements
      
      Add more Windows Event ID detection rules.
      Implement severity levels (Low, Medium, High, Critical).
      Add graphical dashboards for security analysis.
      Support automated threat detection.
      Generate PDF and HTML investigation reports.
      Add MITRE ATT&CK technique mapping.
      Implement real-time Windows Event Log monitoring.
      
      ⚠️ Disclaimer
      
      This project is developed for educational purposes, cybersecurity learning, and defensive security analysis.
      
      The detection results should be treated as potential indicators of suspicious activity and should be validated during security investigations.

