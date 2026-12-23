[sap_web_router_s3://<name>]
account = Account to use for this input.
bucket = Bucket name
endpoint = {bucket} and {region} are replaced. Clear it for Amazon S3. (Default: https://{bucket}.s3.{region}.amazonaws.com)
index = (Default: default)
interval = Time between two polls, in seconds. (Default: 600)
lookback_hours = History collected by the first poll only. (Default: 24)
prefix = Only objects whose key starts with this text
region = For example eu-west-1 (Default: us-east-1)
sourcetype = Type of the logs under this prefix. (Default: sap:icm:http)
python.required = 3.9, 3.13
* For Python scripts only, selects which Python version to use.
* Set to "3.9" to use the Python 3.9 version.
* Set to "3.13" to use the Python 3.13 version.
* Optional.
* Default: not set
