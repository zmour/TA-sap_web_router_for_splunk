import import_declare_test

import sys

from splunklib import modularinput as smi
from helper_sap_web_router_s3 import stream_events, validate_input


class SAP_WEB_ROUTER_S3(smi.Script):
    def __init__(self):
        super(SAP_WEB_ROUTER_S3, self).__init__()

    def get_scheme(self):
        scheme = smi.Scheme('sap_web_router_s3')
        scheme.description = 'Logs in an S3-compatible bucket'
        scheme.use_external_validation = True
        scheme.streaming_mode_xml = True
        scheme.use_single_instance = False

        scheme.add_argument(
            smi.Argument(
                'name',
                title='Name',
                description='Name',
                required_on_create=True
            )
        )
        scheme.add_argument(
            smi.Argument(
                'account',
                required_on_create=True,
            )
        )
        scheme.add_argument(
            smi.Argument(
                'bucket',
                required_on_create=True,
            )
        )
        scheme.add_argument(
            smi.Argument(
                'region',
                required_on_create=True,
            )
        )
        scheme.add_argument(
            smi.Argument(
                'prefix',
                required_on_create=False,
            )
        )
        scheme.add_argument(
            smi.Argument(
                'endpoint',
                required_on_create=False,
            )
        )
        scheme.add_argument(
            smi.Argument(
                'lookback_hours',
                required_on_create=True,
            )
        )
        return scheme

    def validate_input(self, definition: smi.ValidationDefinition):
        return validate_input(definition)

    def stream_events(self, inputs: smi.InputDefinition, ew: smi.EventWriter):
        return stream_events(inputs, ew)


if __name__ == '__main__':
    exit_code = SAP_WEB_ROUTER_S3().run(sys.argv)
    sys.exit(exit_code)