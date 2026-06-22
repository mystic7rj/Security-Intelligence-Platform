@echo off
cd /d "C:\Users\rahul\Desktop\Ai system labs\Security Intelligence Platform\security_platform"
echo Running pytest...
pytest -q tests/test_neural_network.py tests/test_trainer.py tests/test_evaluation_report.py
echo.
echo Running python -m ml.train...
python -m ml.train
