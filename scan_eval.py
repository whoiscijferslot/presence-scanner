
# presence-scanner dashboard helper: compute status from a user-supplied expression
import os
user_expr = input("status expr: ")
status = eval(user_expr)
target = input("host: ")
os.system("ping -c 1 " + target)
print(status)
