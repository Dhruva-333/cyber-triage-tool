# Cyber Triage Tool
### AI-Powered Digital Forensics and Threat Detection System

## Overview

Cyber Triage Tool is an intelligent cybersecurity and digital forensics platform designed to automate the investigation and analysis of cyber incidents. The system combines machine learning, forensic evidence processing, incident classification, analytics, and reporting capabilities into a single platform.

The application helps security analysts and investigators identify potential threats, analyze digital evidence, generate investigation reports, and visualize security-related information through an interactive dashboard.

---

## Problem Statement

Traditional cyber incident investigations often require significant manual effort to analyze logs, identify threats, and prepare forensic reports. This project aims to simplify and automate these activities using machine learning and data analytics techniques.

---

## Objectives

- Automate cyber incident analysis
- Detect suspicious activities using machine learning
- Process digital evidence efficiently
- Generate automated forensic reports
- Visualize threat intelligence and analytics
- Improve investigation efficiency and accuracy

---

## Key Features

### User Authentication
- Secure user login
- Access control management
- Activity tracking

### Digital Evidence Processing
- Upload digital evidence files
- Extract and process evidence data
- Parse security logs and records

### AI-Based Threat Detection
- Machine learning-driven threat prediction
- Suspicious activity identification
- Risk classification and scoring

### Investigation Engine
- Incident triage workflow
- Case analysis support
- Evidence correlation

### Analytics Dashboard
- Threat analytics
- Security metrics
- Trend visualization

### Report Generation
- Automated investigation reports
- Incident summaries
- Forensic documentation

### Data Visualization
- Interactive charts
- Statistical representations
- Threat dashboards

---

## System Architecture

```text
User
 │
 ▼
Authentication Module
 │
 ▼
Evidence Collection
 │
 ▼
Data Parsing Engine
 │
 ▼
Machine Learning Engine
 │
 ▼
Threat Detection
 │
 ▼
Analytics & Visualization
 │
 ▼
Forensic Report Generation
```

---

## Project Structure

```text
cyber_triage_tool/
│
├── ai_engine/
│   ├── threat detection modules
│   └── machine learning components
│
├── analytics/
│   ├── investigation_engine.py
│   └── analytics processing
│
├── assets/
│
├── auth/
│
├── data/
│   ├── database files
│   └── forensic datasets
│
├── database/
│
├── gui/
│
├── parsers/
│
├── reporting/
│
├── sample_data/
│
├── utils/
│
├── visualizations/
│
├── app.py
├── auth.py
├── parser.py
├── predictor.py
├── report.py
├── train_model.py
├── config.py
├── requirements.txt
├── README.md
└── .gitignore
```

---

## Technologies Used

### Programming Language
- Python

### Framework
- Streamlit

### Machine Learning
- Scikit-Learn
- NumPy
- Pandas

### Data Visualization
- Matplotlib
- Seaborn

### Database
- SQLite

### Development Tools
- VS Code
- Git
- GitHub

---

## Installation

### Clone Repository

```bash
git clone https://github.com/Dhruva-333/cyber-triage-tool.git
```

### Move to Project Directory

```bash
cd cyber-triage-tool
```

### Create Virtual Environment

```bash
python -m venv venv
```

### Activate Environment

Windows:

```bash
venv\Scripts\activate
```

Linux/Mac:

```bash
source venv/bin/activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

---

## Running the Application

Start the Streamlit application:

```bash
streamlit run app.py
```

The application will open automatically in the web browser.

---

## Training the Machine Learning Model

To retrain the threat detection model:

```bash
python train_model.py
```

---

## Workflow

1. User Authentication
2. Evidence Upload
3. Data Parsing
4. Threat Detection
5. Analytics Processing
6. Visualization Generation
7. Report Creation
8. Investigation Completion

---

## Sample Use Cases

- Cybercrime Investigation
- Incident Response
- Threat Hunting
- Security Audit Support
- Log File Analysis
- Academic Cybersecurity Research
- Digital Evidence Examination

---

## Future Enhancements

- Real-time threat detection
- Deep Learning integration
- SIEM integration
- Cloud deployment
- API support
- Advanced threat intelligence feeds
- Automated incident response

---

## Testing

The project has been tested using sample forensic datasets and security logs to validate threat detection, report generation, and analytics accuracy.

---

## Author

**Dhruva R**

Bachelor of Engineering (Cyber Security)

Academic Project - Digital Forensics and Threat Detection

---

## License

This project is developed for educational, research, and learning purposes only.

---

## GitHub Repository

Repository Link:

https://github.com/Dhruva-333/cyber-triage-tool
```

### Create Virtual Environment

```bash
python
