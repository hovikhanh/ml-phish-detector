# 🛡️ Phishing Website Detector

> **An AI-powered web application to detect phishing websites using Machine Learning.**

[![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=Streamlit&logoColor=white)](https://streamlit.io/)
[![Python](https://img.shields.io/badge/Python-3.9-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Machine Learning](https://img.shields.io/badge/Model-Random%20Forest-2E8B57?style=for-the-badge)](https://scikit-learn.org/)

**Created by Group 09 – NT522**

## 🌟 Demo & Deployment

Trải nghiệm thử nghiệm hệ thống tại:
- **Hugging Face Space:** [Ml Detect Phishing Website by vika618](https://huggingface.co/spaces/vika618/Ml-Detect-Phishing-Website)
- **Video Demo:** [[NT522.Q11.ANTT] - Demo Project Group09](https://www.youtube.com/results?search_query=NT522.Q11.ANTT+Demo+Project+Group09)

---

## 📖 Overview

Dự án này tập trung vào việc phát hiện các trang web lừa đảo (phishing), đặc biệt là các trang **giả mạo đăng nhập (login pages)**, bằng cách sử dụng các kỹ thuật Học máy (Machine Learning). Hệ thống phân tích các đặc trưng từ URL, mã nguồn HTML và các yếu tố hỗn hợp để đưa ra dự đoán với độ chính xác cao.

### Key Highlights
* **Dataset:** Sử dụng bộ dữ liệu **PILWD-134K** (Phishing Index Login Websites Dataset) với gần 134,000 mẫu.
* **Feature Engineering:** Trích xuất đặc trưng đa dạng (URL, HTML, Hybrid) và tích hợp **LLM (Large Language Models)** để chọn lọc các đặc trưng quan trọng[cite: 303, 309].
* **Model:** Sử dụng **Random Forest** làm mô hình chính với độ chính xác đạt **98%** và AUC **0.9966**.

---

## 📊 Performance

Hiệu năng của các mô hình được huấn luyện trên tập dữ liệu PILWD-134K:

| Model | Accuracy | Precision | Recall | F1-Score | AUC |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Random Forest** 🏆 | **98.00%** | **98.20%** | **97.79%** | **97.99%** | **0.9966** |
| LightGBM | 96.78% | 97.05% | 96.50% | 96.78% | 0.9921 |
| Logistic Regression| 89.29% | 87.61% | 91.49% | 89.51% | 0.9518 |
| SVM (RBF) | 80.23% | 75.91% | 88.57% | 81.75% | - |

> *Kết quả thực nghiệm cho thấy Random Forest là thuật toán tối ưu nhất cho bài toán này với tỷ lệ phát hiện sai thấp nhất.*

---

## 🚀 Quick Start

### Prerequisites
* Python 3.9+
* Git

### Local Development

1. **Clone the repository**
   ```bash
   git clone [https://github.com/hovikhanh/ml-phish-detector.git](https://github.com/hovikhanh/ml-phish-detector.git)
   cd ml-phish-detector
   ```
2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```
3. **Run the application**
   ```bash
   streamlit run app.py
   ```
---

## 🛠️ System Architecture

1. **Input**: Người dùng nhập URL trang web cần kiểm tra.

2. **Preprocessing & Extraction**: Hệ thống tải nội dung trang (HTML) và trích xuất các đặc trưng (Features) thủ công:

    - URL Features: Độ dài, số lượng subdomain, IP address, v.v.

    - HTML Features: Script tags, iframes, hidden elements, v.v.

    - Hybrid Features: So khớp domain trong title, copyright, nội dung body.

3. **Classification**: Vector đặc trưng được đưa vào mô hình Random Forest đã huấn luyện.

4. **Output**: Kết quả dự đoán (Phishing ❌ hoặc Legitimate ✅) kèm theo giải thích các đặc trưng quan trọng.
---

## 🤝 Collaborators

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/hovikhanh">
        <img src="https://avatars.githubusercontent.com/u/85947145?v=4" width="100px;" alt="ViKa_618"/><br />
        <sub><b>vika</b></sub>
      </a>
      <br />
      <!-- 💻 Project Lead -->
    </td>
    <td align="center">
      <a href="https://github.com/alicestones">
        <img src="https://avatars.githubusercontent.com/u/115907493?v=4" width="100px;" alt="alicestones"/><br />
        <sub><b>alicestones</b></sub>
      </a>
      <br />
      <!-- 🧪 Testing & Examples -->
    </td>
  </tr>
</table>

---

## 🔗 References
- M. Sánchez-Paniagua et al., "Phishing websites detection using a novel multipurpose dataset...", Expert Systems with Applications, 2022.

- A. Aljofey et al., "An effective detection approach for phishing websites using URL and HTML features", Scientific Reports, 2022.
