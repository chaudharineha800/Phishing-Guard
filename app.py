import gradio as gr
from checker import check_url, check_qr


def predict_url(url):
    if not url:
        return "⚠️ Enter a URL"

    return check_url(url)


def predict_qr(image):
    if image is None:
        return "⚠️ Upload a QR image or use webcam"

    return check_qr(image)


custom_css = """
.gradio-container{
    max-width:850px !important;
    margin:auto;
}

h1{
    text-align:center;
    font-size:34px;
    font-weight:700;
    margin-bottom:6px;
}

.subtitle{
    text-align:center;
    color:#64748b;
    margin-bottom:25px;
    font-size:16px;
}

.result-box textarea{
    font-size:16px !important;
    min-height:180px !important;
}

footer{
    visibility:hidden;
}
"""


with gr.Blocks(
    theme=gr.themes.Soft(
        primary_hue="blue",
        secondary_hue="green"
    ),
    css=custom_css,
    title="Phishing Guard"
) as demo:

    gr.Markdown("# 🔐 Phishing Guard")

    gr.Markdown(
        "<div class='subtitle'>Check whether a URL or QR code is safe or suspicious</div>"
    )

    with gr.Tabs():

        with gr.Tab("🌐 URL Checker"):

            url_input = gr.Textbox(
                placeholder="https://example.com",
                show_label=False
            )

            url_btn = gr.Button(
                "Check URL",
                variant="primary",
                size="lg"
            )

            url_output = gr.Textbox(
                label="Result",
                elem_classes="result-box",
                lines=8
            )

            url_btn.click(
                predict_url,
                inputs=url_input,
                outputs=url_output
            )

        with gr.Tab("📷 QR Checker"):

            qr_input = gr.Image(
                type="filepath",
                label="Upload QR Code or Scan with Webcam",
                sources=["upload", "webcam"]
            )

            qr_btn = gr.Button(
                "Scan QR",
                variant="primary",
                size="lg"
            )

            qr_output = gr.Textbox(
                label="Result",
                elem_classes="result-box",
                lines=8
            )

            qr_btn.click(
                predict_qr,
                inputs=qr_input,
                outputs=qr_output
            )

    gr.Examples(
        examples=[
            ["https://google.com"],
            ["https://github.com"],
            ["http://paypal-login-secure-update.com"]
        ],
        inputs=url_input
    )


demo.launch()