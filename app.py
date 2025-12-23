# app.py
import streamlit as st
import joblib
import pandas as pd
import requests
from utils import FeatureExtractor
import numpy as np

# ============================================
# CẤU HÌNH TRANG
# ============================================
st.set_page_config(
    page_title="Kiểm tra Website Lừa đảo",
    page_icon="🛡️",
    layout="centered",
    initial_sidebar_state="collapsed"
)

# ============================================
# CSS TÙY CHỈNH - PHONG CÁCH TỐI GIẢN
# ============================================
st.markdown("""
<style>
    /* Font chữ */
    @import url('https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@300;400;500;600;700&display=swap');
    
    * {
        font-family: 'Be Vietnam Pro', sans-serif;
    }
    
    /* Ẩn branding Streamlit */
    #MainMenu, footer, header {visibility: hidden;}
    
    /* Container chính */
    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
        max-width: 800px;
    }
    
    /* Tiêu đề chính */
    .app-header {
        text-align: center;
        padding: 1.5rem 0;
        margin-bottom: 1rem;
    }
    
    .app-header h1 {
        font-size: 1.8rem;
        font-weight: 600;
        color: #1a1a2e;
        margin-bottom: 0.3rem;
    }
    
    .app-header p {
        color: #6b7280;
        font-size: 0.95rem;
        font-weight: 400;
    }
    
    /* Card nhập liệu */
    .input-section {
        background: #ffffff;
        border: 1px solid #e5e7eb;
        border-radius: 12px;
        padding: 1.5rem;
        margin-bottom: 1.5rem;
    }
    
    /* Kết quả AN TOÀN */
    .result-safe {
        background: #ecfdf5;
        border: 1px solid #a7f3d0;
        border-radius: 12px;
        padding: 1.5rem;
        text-align: center;
        margin: 1rem 0;
    }
    
    .result-safe h3 {
        color: #065f46;
        font-size: 1.3rem;
        font-weight: 600;
        margin-bottom: 0.5rem;
    }
    
    .result-safe p {
        color: #047857;
        font-size: 0.9rem;
    }
    
    /* Kết quả NGUY HIỂM */
    .result-danger {
        background: #fef2f2;
        border: 1px solid #fecaca;
        border-radius: 12px;
        padding: 1.5rem;
        text-align: center;
        margin: 1rem 0;
    }
    
    .result-danger h3 {
        color: #991b1b;
        font-size: 1.3rem;
        font-weight: 600;
        margin-bottom: 0.5rem;
    }
    
    .result-danger p {
        color: #b91c1c;
        font-size: 0.9rem;
    }
    
    /* Thẻ thông tin */
    .info-card {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 1rem;
        margin: 0.5rem 0;
    }
    
    .info-card-title {
        font-size: 0.8rem;
        color: #64748b;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin-bottom: 0.3rem;
    }
    
    .info-card-value {
        font-size: 1.4rem;
        font-weight: 600;
        color: #1e293b;
    }
    
    /* Cảnh báo */
    .warning-item {
        background: #fffbeb;
        border-left: 3px solid #f59e0b;
        padding: 0.8rem 1rem;
        margin: 0.5rem 0;
        border-radius: 0 8px 8px 0;
        font-size: 0.9rem;
        color: #92400e;
    }
    
    /* Thông tin thêm */
    .info-item {
        background: #f0f9ff;
        border-left: 3px solid #0ea5e9;
        padding: 0.8rem 1rem;
        margin: 0.5rem 0;
        border-radius: 0 8px 8px 0;
        font-size: 0.9rem;
        color: #0c4a6e;
    }
    
    /* Nút bấm */
    .stButton > button {
        background: #1a1a2e;
        color: white;
        border: none;
        border-radius: 8px;
        padding: 0.6rem 1.5rem;
        font-weight: 500;
        font-size: 0.95rem;
        transition: all 0.2s;
    }
    
    .stButton > button:hover {
        background: #16213e;
        box-shadow: 0 4px 12px rgba(0,0,0,0.15);
    }
    
    /* Input field */
    .stTextInput > div > div > input {
        border-radius: 8px;
        border: 1px solid #d1d5db;
        padding: 0.7rem 1rem;
        font-size: 1rem;
    }
    
    .stTextInput > div > div > input:focus {
        border-color: #1a1a2e;
        box-shadow: 0 0 0 2px rgba(26,26,46,0.1);
    }
    
    /* Divider */
    .section-divider {
        height: 1px;
        background: #e5e7eb;
        margin: 1.5rem 0;
    }
    
    /* Footer */
    .app-footer {
        text-align: center;
        padding: 2rem 0 1rem;
        color: #9ca3af;
        font-size: 0.85rem;
    }
    
    .app-footer strong {
        color: #6b7280;
    }
    
    /* Expander styling */
    .streamlit-expanderHeader {
        font-size: 0.9rem;
        font-weight: 500;
        color: #374151;
    }
</style>
""", unsafe_allow_html=True)

# ============================================
# LOAD MODEL
# ============================================
@st.cache_resource
def load_model():
    try:
        model = joblib.load('model/Random_Forest.joblib')
        extractor = FeatureExtractor()
        return model, extractor
    except Exception as e:
        st.error(f"Không thể tải model: {e}")
        return None, None

model, extractor = load_model()

# ============================================
# HEADER
# ============================================
st.markdown("""
<div class="app-header">
    <h1>🔒 Kiểm tra Website Lừa đảo</h1>
    <p>Nhập địa chỉ trang web để kiểm tra độ an toàn</p>
</div>
""", unsafe_allow_html=True)

# ============================================
# PHẦN NHẬP URL
# ============================================
url_input = st.text_input(
    "Địa chỉ URL",
    placeholder="Ví dụ: https://example.com/login",
    label_visibility="collapsed"
)

col1, col2, col3 = st.columns([1, 1, 1])
with col2:
    check_btn = st.button("Kiểm tra ngay", use_container_width=True)

# ============================================
# XỬ LÝ KIỂM TRA
# ============================================
if check_btn:
    if not url_input:
        st.warning("Vui lòng nhập một địa chỉ URL.")
    elif model is None:
        st.error("Hệ thống chưa sẵn sàng. Vui lòng thử lại sau.")
    else:
        # Chuẩn hóa URL
        if not url_input.startswith(('http://', 'https://')):
            url_input = 'http://' + url_input
        
        with st.spinner("Đang phân tích..."):
            try:
                # Tải HTML
                headers = {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                }
                response = requests.get(url_input, headers=headers, timeout=8, verify=False)
                html_content = response.text
                
                # Trích xuất đặc trưng
                features = extractor.extract(url_input, html_content)
                
                if features is None:
                    st.error("Không thể phân tích URL này.")
                else:
                    # Dự đoán
                    df = pd.DataFrame([features])
                    prediction = model.predict(df)[0]
                    # 4. Tính độ tin cậy (Confidence)
                    confidence = 0.0
                    if hasattr(model, "predict_proba"):
                        proba = model.predict_proba(df)[0]
                        # proba thường có dạng [prob_safe, prob_phishing]
                        # Chúng ta lấy xác suất cao nhất làm độ tin cậy cho dự đoán đó
                        confidence = np.max(proba) * 100
                    else:
                        # Fallback nếu model không hỗ trợ predict_proba (ít khi xảy ra với RF)
                        confidence = 90.0
                    # # Độ tin cậy
                    # if hasattr(model, "predict_proba"):
                    #     proba = model.predict_proba(df)[0]
                    #     confidence = max(proba) * 100
                    # else:
                    #     confidence = 90.0
                    
                    # Lấy giải thích
                    warnings, infos = extractor.interpret_features(features)
                    
                    # ========== HIỂN THỊ KẾT QUẢ ==========
                    st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
                    
                    # Kết quả chính
                    if prediction == 1:
                        st.markdown("""
                        <div class="result-danger">
                            <h3>⚠️ Cảnh báo: Phát hiện dấu hiệu lừa đảo</h3>
                            <p>Trang web này có nhiều đặc điểm đáng ngờ. Không nên nhập thông tin cá nhân.</p>
                        </div>
                        """, unsafe_allow_html=True)
                    else:
                        st.markdown("""
                        <div class="result-safe">
                            <h3>✓ Trang web có vẻ an toàn</h3>
                            <p>Không phát hiện dấu hiệu lừa đảo rõ ràng. Vẫn nên cẩn thận khi chia sẻ thông tin.</p>
                        </div>
                        """, unsafe_allow_html=True)
                    
                    # Thông số
                    c1, c2, c3 = st.columns(3)
                    
                    with c1:
                        st.markdown(f"""
                        <div class="info-card">
                            <div class="info-card-title">Độ tin cậy</div>
                            <div class="info-card-value">{confidence:.0f}%</div>
                        </div>
                        """, unsafe_allow_html=True)
                    
                    with c2:
                        risk = "Cao" if prediction == 1 else "Thấp"
                        st.markdown(f"""
                        <div class="info-card">
                            <div class="info-card-title">Mức độ rủi ro</div>
                            <div class="info-card-value">{risk}</div>
                        </div>
                        """, unsafe_allow_html=True)
                    
                    with c3:
                        st.markdown(f"""
                        <div class="info-card">
                            <div class="info-card-title">Đặc trưng phân tích</div>
                            <div class="info-card-value">{len(features)}</div>
                        </div>
                        """, unsafe_allow_html=True)
                    
                    # Chi tiết phân tích
                    if warnings or infos:
                        st.markdown("#### Chi tiết phân tích")
                        
                        for w in warnings:
                            # Loại bỏ markdown bold để hiển thị đẹp hơn
                            clean_text = w.replace("**", "")
                            st.markdown(f'<div class="warning-item">{clean_text}</div>', unsafe_allow_html=True)
                        
                        for i in infos:
                            clean_text = i.replace("**", "")
                            st.markdown(f'<div class="info-item">{clean_text}</div>', unsafe_allow_html=True)
                    
                    # Thông tin kỹ thuật (ẩn mặc định)
                    with st.expander("Xem chi tiết kỹ thuật"):
                        # Hiển thị dạng bảng gọn
                        feature_df = pd.DataFrame({
                            'Đặc trưng': list(features.keys()),
                            'Giá trị': list(features.values())
                        })
                        st.dataframe(feature_df, use_container_width=True, hide_index=True)
                        
            except requests.exceptions.Timeout:
                st.error("Không thể kết nối đến trang web (quá thời gian chờ).")
            except requests.exceptions.RequestException as e:
                st.error(f"Lỗi kết nối: Không thể truy cập trang web này.")
                st.info("Trang web có thể đã bị gỡ hoặc chặn truy cập.")
            except Exception as e:
                st.error(f"Đã xảy ra lỗi: {str(e)}")

# ============================================
# FOOTER
# ============================================
st.markdown('<div class="section-divider"></div>', unsafe_allow_html=True)
st.markdown("""
<div class="app-footer">
    <strong>Vika – Group 09</strong><br>
    Hệ thống phát hiện website lừa đảo
</div>
""", unsafe_allow_html=True)