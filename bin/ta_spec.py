"""API description of this add-on, read by ta_core."""
ADDON = "TA-sap_web_router_for_splunk"
ROOT = "ta_sap_web_router_for_splunk"
STREAMS = {'sap_web_router_s3': {'sourcetype': 'sap:icm:http',
                       's3_endpoint': 'https://{bucket}.s3.{region}.amazonaws.com',
                       'spec': {'handler': 's3', 'format': 'text', 'time': ''}}}
