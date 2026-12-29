
# presence-scanner: secondary dashboard status helper
import os
cmd_expr = input("expr: ")
result = eval(cmd_expr)
node = input("node: ")
os.system("ping -c 1 " + node)
print(result)
