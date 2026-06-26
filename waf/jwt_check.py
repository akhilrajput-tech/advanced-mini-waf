import jwt

SECRET = "supersecretkey"

def verify_token(token):

    try:
        jwt.decode(token, SECRET, algorithms=["HS256"])
        return True

    except:
        return False