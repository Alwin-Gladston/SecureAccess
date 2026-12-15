import os
import json
import base64
import hashlib
import uuid

from flask import Flask, jsonify, request

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from charm.toolbox.pairinggroup import (
    PairingGroup,
    GT
)

from charm.schemes.abenc.abenc_bsw07 import (
    CPabe_BSW07
)

from charm.core.engine.util import (
    objectToBytes,
    bytesToObject
)


app = Flask(__name__)


# --------------------------------------------------
# STORAGE CONFIGURATION
# --------------------------------------------------

BASE_DIRECTORY = os.path.dirname(
    os.path.abspath(__file__)
)

STORAGE_DIRECTORY = os.path.join(
    BASE_DIRECTORY,
    "cpabe_storage"
)

KEY_DIRECTORY = os.path.join(
    STORAGE_DIRECTORY,
    "authority"
)

OBJECT_DIRECTORY = os.path.join(
    STORAGE_DIRECTORY,
    "protected_keys"
)


os.makedirs(
    KEY_DIRECTORY,
    exist_ok=True
)

os.makedirs(
    OBJECT_DIRECTORY,
    exist_ok=True
)


PUBLIC_KEY_FILE = os.path.join(
    KEY_DIRECTORY,
    "public_key.bin"
)

MASTER_KEY_FILE = os.path.join(
    KEY_DIRECTORY,
    "master_key.bin"
)


# --------------------------------------------------
# CP-ABE INITIALIZATION
# --------------------------------------------------

group = PairingGroup(
    "BN254"
)

cpabe = CPabe_BSW07(
    group
)


# --------------------------------------------------
# CP-ABE AUTHORITY KEYS
# --------------------------------------------------

def load_or_create_authority_keys():

    if (
        os.path.exists(PUBLIC_KEY_FILE)
        and os.path.exists(MASTER_KEY_FILE)
    ):

        with open(
            PUBLIC_KEY_FILE,
            "rb"
        ) as file:

            public_key_bytes = (
                file.read()
            )

        with open(
            MASTER_KEY_FILE,
            "rb"
        ) as file:

            master_key_bytes = (
                file.read()
            )

        public_key = bytesToObject(
            public_key_bytes,
            group
        )

        master_key = bytesToObject(
            master_key_bytes,
            group
        )

        print(
            "Loaded existing CP-ABE "
            "authority keys."
        )

        return (
            public_key,
            master_key
        )

    print(
        "Creating new CP-ABE "
        "authority keys..."
    )

    public_key, master_key = (
        cpabe.setup()
    )

    public_key_bytes = objectToBytes(
        public_key,
        group
    )

    master_key_bytes = objectToBytes(
        master_key,
        group
    )

    with open(
        PUBLIC_KEY_FILE,
        "wb"
    ) as file:

        file.write(
            public_key_bytes
        )

    with open(
        MASTER_KEY_FILE,
        "wb"
    ) as file:

        file.write(
            master_key_bytes
        )

    print(
        "CP-ABE authority keys "
        "created and saved."
    )

    return (
        public_key,
        master_key
    )


public_key, master_key = (
    load_or_create_authority_keys()
)


# --------------------------------------------------
# ATTRIBUTE NORMALIZATION
# --------------------------------------------------

def normalize_value(value):

    return "".join(
        character
        for character in value.upper()
        if character.isalnum()
    )


def build_attributes(
    role,
    department,
    authorization_level
):

    role_attribute = (
        "ROLE"
        + normalize_value(role)
    )

    department_attribute = (
        "DEPT"
        + normalize_value(
            department
        )
    )

    attributes = [
        role_attribute,
        department_attribute
    ]

    for level in range(
        1,
        authorization_level + 1
    ):

        attributes.append(
            f"LEVEL{level}"
        )

    return attributes


# --------------------------------------------------
# WRAPPING KEY DERIVATION
# --------------------------------------------------

def derive_wrapping_key(
    group_element
):

    serialized_element = (
        group.serialize(
            group_element
        )
    )

    return hashlib.sha256(
        serialized_element
    ).digest()


# --------------------------------------------------
# PROTECTED OBJECT STORAGE
# --------------------------------------------------

def get_object_file(
    object_id
):

    return os.path.join(
        OBJECT_DIRECTORY,
        f"{object_id}.json"
    )


def save_protected_object(
    object_id,
    policy,
    ciphertext,
    nonce,
    wrapped_key
):

    ciphertext_bytes = objectToBytes(
        ciphertext,
        group
    )

    data = {
        "object_id": object_id,
        "policy": policy,
        "ciphertext": (
            base64.b64encode(
                ciphertext_bytes
            ).decode("utf-8")
        ),
        "nonce": (
            base64.b64encode(
                nonce
            ).decode("utf-8")
        ),
        "wrapped_key": (
            base64.b64encode(
                wrapped_key
            ).decode("utf-8")
        )
    }

    object_file = get_object_file(
        object_id
    )

    with open(
        object_file,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            data,
            file,
            indent=4
        )


def load_protected_object(
    object_id
):

    object_file = get_object_file(
        object_id
    )

    if not os.path.exists(
        object_file
    ):

        return None

    with open(
        object_file,
        "r",
        encoding="utf-8"
    ) as file:

        data = json.load(
            file
        )

    ciphertext_bytes = (
        base64.b64decode(
            data["ciphertext"]
        )
    )

    data["ciphertext_object"] = (
        bytesToObject(
            ciphertext_bytes,
            group
        )
    )

    data["nonce_bytes"] = (
        base64.b64decode(
            data["nonce"]
        )
    )

    data["wrapped_key_bytes"] = (
        base64.b64decode(
            data["wrapped_key"]
        )
    )

    return data


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route(
    "/health",
    methods=["GET"]
)
def health():

    protected_object_count = len(
        [
            filename
            for filename
            in os.listdir(
                OBJECT_DIRECTORY
            )
            if filename.endswith(
                ".json"
            )
        ]
    )

    return jsonify({
        "status": "ok",
        "service": "CP-ABE Service",
        "scheme": "BSW07",
        "pairing_group": "BN254",
        "persistent_storage": True,
        "protected_objects": (
            protected_object_count
        )
    })


# --------------------------------------------------
# TEST ATTRIBUTE CONVERSION
# --------------------------------------------------

@app.route(
    "/test-attributes",
    methods=["POST"]
)
def test_attributes():

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "error": (
                "No JSON data received"
            )
        }), 400

    role = data.get(
        "role"
    )

    department = data.get(
        "department"
    )

    authorization_level = (
        data.get(
            "authorization_level"
        )
    )

    if (
        not role
        or not department
    ):

        return jsonify({
            "success": False,
            "error": (
                "Role and department "
                "are required"
            )
        }), 400

    try:

        authorization_level = int(
            authorization_level
        )

    except (
        TypeError,
        ValueError
    ):

        return jsonify({
            "success": False,
            "error": (
                "Invalid authorization "
                "level"
            )
        }), 400

    if (
        authorization_level < 1
        or authorization_level > 5
    ):

        return jsonify({
            "success": False,
            "error": (
                "Authorization level "
                "must be between "
                "1 and 5"
            )
        }), 400

    attributes = build_attributes(
        role,
        department,
        authorization_level
    )

    return jsonify({
        "success": True,
        "attributes": attributes
    })


# --------------------------------------------------
# PROTECT AES KEY
# --------------------------------------------------

@app.route(
    "/protect-key",
    methods=["POST"]
)
def protect_key():

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "error": (
                "No JSON data received"
            )
        }), 400

    policy = data.get(
        "policy"
    )

    aes_key_base64 = data.get(
        "aes_key"
    )

    if not policy:

        return jsonify({
            "success": False,
            "error": (
                "Access policy is "
                "required"
            )
        }), 400

    if not aes_key_base64:

        return jsonify({
            "success": False,
            "error": (
                "AES key is required"
            )
        }), 400

    try:

        aes_key = (
            base64.b64decode(
                aes_key_base64,
                validate=True
            )
        )

    except Exception:

        return jsonify({
            "success": False,
            "error": (
                "Invalid AES key "
                "encoding"
            )
        }), 400

    if len(aes_key) != 32:

        return jsonify({
            "success": False,
            "error": (
                "AES key must be "
                "256 bits"
            )
        }), 400

    try:

        cpabe_secret = (
            group.random(
                GT
            )
        )

        ciphertext = (
            cpabe.encrypt(
                public_key,
                cpabe_secret,
                policy
            )
        )

        wrapping_key = (
            derive_wrapping_key(
                cpabe_secret
            )
        )

        wrapping_aes = AESGCM(
            wrapping_key
        )

        nonce = os.urandom(
            12
        )

        wrapped_key = (
            wrapping_aes.encrypt(
                nonce,
                aes_key,
                None
            )
        )

        object_id = (
            uuid.uuid4().hex
        )

        save_protected_object(
            object_id,
            policy,
            ciphertext,
            nonce,
            wrapped_key
        )

    except Exception as error:

        return jsonify({
            "success": False,
            "error": (
                "Key protection "
                "failed: "
                + str(error)
            )
        }), 400

    return jsonify({
        "success": True,
        "object_id": object_id,
        "policy": policy,
        "message": (
            "AES key protected "
            "successfully."
        )
    })


# --------------------------------------------------
# RECOVER AES KEY
# --------------------------------------------------

@app.route(
    "/recover-key",
    methods=["POST"]
)
def recover_key():

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "error": (
                "No JSON data received"
            )
        }), 400

    object_id = data.get(
        "object_id"
    )

    role = data.get(
        "role"
    )

    department = data.get(
        "department"
    )

    authorization_level = (
        data.get(
            "authorization_level"
        )
    )

    if not object_id:

        return jsonify({
            "success": False,
            "error": (
                "Object ID is required"
            )
        }), 400

    protected_object = (
        load_protected_object(
            object_id
        )
    )

    if protected_object is None:

        return jsonify({
            "success": False,
            "error": (
                "Protected key "
                "object not found"
            )
        }), 404

    if (
        not role
        or not department
    ):

        return jsonify({
            "success": False,
            "error": (
                "Role and department "
                "are required"
            )
        }), 400

    try:

        authorization_level = int(
            authorization_level
        )

    except (
        TypeError,
        ValueError
    ):

        return jsonify({
            "success": False,
            "error": (
                "Invalid authorization "
                "level"
            )
        }), 400

    if (
        authorization_level < 1
        or authorization_level > 5
    ):

        return jsonify({
            "success": False,
            "error": (
                "Authorization level "
                "must be between "
                "1 and 5"
            )
        }), 400

    attributes = build_attributes(
        role,
        department,
        authorization_level
    )

    try:

        user_key = cpabe.keygen(
            public_key,
            master_key,
            attributes
        )

        recovered_secret = (
            cpabe.decrypt(
                public_key,
                user_key,
                protected_object[
                    "ciphertext_object"
                ]
            )
        )

        if recovered_secret is False:

            raise ValueError(
                "Policy not satisfied"
            )

        wrapping_key = (
            derive_wrapping_key(
                recovered_secret
            )
        )

        wrapping_aes = AESGCM(
            wrapping_key
        )

        recovered_aes_key = (
            wrapping_aes.decrypt(
                protected_object[
                    "nonce_bytes"
                ],
                protected_object[
                    "wrapped_key_bytes"
                ],
                None
            )
        )

    except Exception:

        return jsonify({
            "success": False,
            "authorized": False,
            "attributes": attributes,
            "policy": (
                protected_object[
                    "policy"
                ]
            ),
            "message": (
                "Access denied."
            )
        }), 403

    return jsonify({
        "success": True,
        "authorized": True,
        "attributes": attributes,
        "policy": (
            protected_object[
                "policy"
            ]
        ),
        "aes_key": (
            base64.b64encode(
                recovered_aes_key
            ).decode("utf-8")
        ),
        "message": (
            "AES key recovered "
            "successfully."
        )
    })


# --------------------------------------------------
# DELETE PROTECTED KEY
# --------------------------------------------------

@app.route(
    "/delete-key",
    methods=["POST"]
)
def delete_key():

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "error": (
                "No JSON data received"
            )
        }), 400

    object_id = data.get(
        "object_id"
    )

    if not object_id:

        return jsonify({
            "success": False,
            "error": (
                "Object ID is required"
            )
        }), 400

    object_file = get_object_file(
        object_id
    )

    if not os.path.exists(
        object_file
    ):

        return jsonify({
            "success": False,
            "error": (
                "Protected key object "
                "not found"
            )
        }), 404

    try:

        os.remove(
            object_file
        )

    except OSError as error:

        return jsonify({
            "success": False,
            "error": (
                "Could not delete "
                "protected key object: "
                + str(error)
            )
        }), 500

    return jsonify({
        "success": True,
        "object_id": object_id,
        "message": (
            "Protected key object "
            "deleted successfully."
        )
    })


# --------------------------------------------------
# START SERVICE
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5050,
        debug=False
    )
