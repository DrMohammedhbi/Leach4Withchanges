import sys

import pandas as pd 
from pycaret.classification import load_model, predict_model

model = load_model('../sinkhole_detection_model')
data = pd.read_csv(sys.argv[1])
predictions = predict_model(model, data=data)
predictions[['Node','prediction_label']].to_csv('predictions.csv', index=False)

