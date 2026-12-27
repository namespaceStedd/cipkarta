package namespace.stedd.mifare.plus;

import namespace.stedd.data.adapter.Notify;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.AuthenticationType;
import namespace.stedd.mifare.type.ValueTypeParameter;

import static namespace.stedd.mifare.type.DataProtection.*;
import static namespace.stedd.mifare.plus.MifarePlusCommand.*;

/**
 * Обмен данными с картой Mifare Plus.
 * @author Namespace Stedd
 */
public class MifarePlusControl extends CmdSystem {

    /**
     * Создание центра обмена данными с картой Mifare Plus.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public MifarePlusControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Управление аутентификацией.
     * @author Namespace Stedd
     * @param authType тип операции аутентификации:
     *                 <ul>
     *                     <li>0x01 – первичная</li>
     *                     <li>0x0F – последующая</li>
     *                     <li>0x00 – сброс аутентификации</li>
     *                 </ul>
     * @param keyType тип ключа для аутентификации
     * @param sectorNumber номер сектора для аутентификации
     * @param keyFlashAddress адрес ключа во flash-памяти считывателя для аутентификации
     * @param pcdCap2 блок характеристик считывателя
     * @return успех аутентификации
     */
    public boolean authenticate(AuthenticationType.MifarePlus authType,
                                ValueTypeParameter keyType,
                                int sectorNumber,
                                byte[] keyFlashAddress,
                                @Notify("Пока отсутствует, будет обращён в pcdCap2[0]") byte... pcdCap2) {
        // Обращение в pcdCap2[0] в связи с временным неподдерживанием
        pcdCap2 = new byte[0];
        // Сама аутентификация
        return this.applied(MifarePlusAuthenticate, ExoCollection.mergeArrays(
                new byte[] { authType.getCode(), keyType.getParameterValue(), (byte) sectorNumber },
                ExoCollection.leadToLength(2, keyFlashAddress),
                ExoCollection.mergeArrays((byte) pcdCap2.length, pcdCap2)
        ));
    }

    /**
     * Прибавление значения.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value слагаемое, на которое увеличивается значение
     * @return успех прибавления значения
     */
    public boolean increment(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value) {
        return this.applied(MifarePlusIncrement, ExoCollection.mergeArrays(
                new byte[] { encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                ExoCollection.leadToLength(4, value)
        ));
    }

    /**
     * Прибавление значения.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value слагаемое, на которое увеличивается значение
     * @return успех прибавления значения
     */
    public boolean increment(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, int value) {
        return this.increment(encryptionMode, sourceSectorNumber, sourceBlockNumber, ExoNumber.toByteArray(value));
    }

    /**
     * Вычитание значения.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value вычитаемое, на которое уменьшается значение
     * @return успех вычитания значения
     */
    public boolean decrement(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value) {
        return this.applied(MifarePlusDecrement, ExoCollection.mergeArrays(
                new byte[] { encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                ExoCollection.leadToLength(4, value)
        ));
    }

    /**
     * Вычитание значения.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value вычитаемое, на которое уменьшается значение
     * @return успех вычитания значения
     */
    public boolean decrement(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, int value) {
        return this.decrement(encryptionMode, sourceSectorNumber, sourceBlockNumber, ExoNumber.toByteArray(value));
    }

    /**
     * Запись данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех записи
     */
    public boolean transfer(Mode encryptionMode, int destinationSectorNumber, int destinationBlockNumber) {
        return this.applied(MifarePlusTransfer, encryptionMode.getValue(), (byte) destinationSectorNumber, (byte) destinationBlockNumber);
    }

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value слагаемое, на которое увеличивается значение
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех прибавления значения
     */
    public boolean incrementTransfer(Mode encryptionMode,
                                  int sourceSectorNumber,
                                  int sourceBlockNumber,
                                  byte[] value,
                                  int destinationSectorNumber,
                                  int destinationBlockNumber) {
        return this.applied(MifarePlusIncrementTransfer, ExoCollection.mergeArrays(
                new byte[] { encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                ExoCollection.leadToLength(4, value),
                new byte[] { (byte) destinationSectorNumber, (byte) destinationBlockNumber }
        ));
    }

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value слагаемое, на которое увеличивается значение
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех прибавления значения
     */
    public boolean incrementTransfer(Mode encryptionMode,
                                     int sourceSectorNumber,
                                     int sourceBlockNumber,
                                     int value,
                                     int destinationSectorNumber,
                                     int destinationBlockNumber) {
        return this.incrementTransfer(
                encryptionMode,
                sourceSectorNumber, sourceBlockNumber,
                ExoNumber.toByteArray(value),
                destinationSectorNumber, destinationBlockNumber
        );
    }

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value вычитаемое, на которое уменьшается значение
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех вычитания значения
     */
    public boolean decrementTransfer(Mode encryptionMode,
                                  int sourceSectorNumber,
                                  int sourceBlockNumber,
                                  byte[] value,
                                  int destinationSectorNumber,
                                  int destinationBlockNumber) {
        return this.applied(MifarePlusDecrementTransfer, ExoCollection.mergeArrays(
                new byte[] { encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                ExoCollection.leadToLength(4, value),
                new byte[] { (byte) destinationSectorNumber, (byte) destinationBlockNumber }
        ));
    }

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value вычитаемое, на которое уменьшается значение
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех вычитания значения
     */
    public boolean decrementTransfer(Mode encryptionMode,
                                     int sourceSectorNumber,
                                     int sourceBlockNumber,
                                     int value,
                                     int destinationSectorNumber,
                                     int destinationBlockNumber) {
        return this.decrementTransfer(
                encryptionMode,
                sourceSectorNumber, sourceBlockNumber,
                ExoNumber.toByteArray(value),
                destinationSectorNumber, destinationBlockNumber
        );
    }

    /**
     * Запись данных блока значения в буфер переноса.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @return успех записи
     */
    public boolean restore(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber) {
        return this.applied(MifarePlusRestore, encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber);
    }

    /**
     * Начальный и промежуточный запрос поддержки виртуальных карт.
     * @author Namespace Stedd
     * @param iid идентификатор инсталляции
     * @return успех поддержки
     */
    public boolean virtualCardSupport(byte[] iid) {
        return this.applied(MifarePlusVirtualCardSupport, iid);
    }

    /**
     * Завершающий запрос поддержки виртуальных карт.
     * @author Namespace Stedd
     * @param iid идентификатор инсталляции
     * @param kencFlashAddress адрес ключа VC Polling ENC Key во flash-памяти считывателя
     * @param kmacFlashAddress адрес ключа VC Polling MAC Key во flash-памяти считывателя
     * @param pcdCap блок характеристик считывателя
     * @return информация о карте
     */
    public CardPlusInfo virtualCardSupportLast(byte[] iid, byte[] kencFlashAddress, byte[] kmacFlashAddress, @Notify("Пока отсутствует, будет обращён в pcdCap[0]") byte... pcdCap) {
        // Обращение в pcdCap[0] в связи с временным неподдерживанием
        pcdCap = new byte[0];
        // Сам завершающий запрос
        byte[] data = this.getData(MifarePlusVirtualCardSupportLast, ExoCollection.mergeArrays(
                iid,
                ExoCollection.leadToLength(2, kencFlashAddress),
                ExoCollection.leadToLength(2, kmacFlashAddress),
                ExoCollection.mergeArrays((byte) pcdCap.length, pcdCap)
        ));
        return CardPlusInfo.of(data);
    }

    /**
     * Снятие выбора виртуальной карты.
     * @author Namespace Stedd
     * @return успех снятия выбора
     */
    public boolean virtualCardDeselect() {
        return this.applied(MifarePlusVirtualCardDeselect);
    }

    /**
     * Выбор виртуальной карты.
     * @author Namespace Stedd
     * @param kselFlashAddress адрес ключа Select VC Key во flash-памяти считывателя
     * @param piccCap характеристики карты
     * @param paddedUID идентификатор карты (4-байтовых или 7-байтовый), паддированный до длины 13 байт
     * @return успех выбора
     */
    public boolean virtualCardSelect(byte[] kselFlashAddress, byte[] piccCap, byte[] paddedUID) {
        return this.applied(MifarePlusVirtualCardSelect, ExoCollection.mergeArrays(
                ExoCollection.leadToLength(2, kselFlashAddress),
                ExoCollection.leadToLength(2, piccCap),
                ExoCollection.leadToLength(13, paddedUID)
        ));
    }

    /**
     * Выбор виртуальной карты.
     * @author Namespace Stedd
     * @param kselFlashAddress адрес ключа Select VC Key во flash-памяти считывателя
     * @param cardInfo информация о карте Mifare Plus
     * @return успех выбора
     */
    public boolean virtualCardSelect(byte[] kselFlashAddress, CardPlusInfo cardInfo) {
        return this.virtualCardSelect(kselFlashAddress, cardInfo.getPiccCap(), cardInfo.getPaddedUID());
    }

    /**
     * Чтение данных.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param valueType тип читаемого значения
     * @param sectorNumber номер сектора, в котором нужно производить чтение
     * @param blockNumber номер блока, с которого требуется начать считывание данных
     * @param blocksCount количество блоков данных, которое нужно прочитать (1..3)
     * @return прочитанные данные
     */
    public byte[] readData(Mode encryptionMode, ValueTypeParameter valueType, int sectorNumber, int blockNumber, int blocksCount) {
        return this.getDynamicDataOnly(
                MifarePlusReadData,
                encryptionMode.getValue(),
                valueType.getParameterValue(),
                (byte) sectorNumber, (byte) blockNumber,
                (byte) Math.clamp(blocksCount, 1, 3)
        );
    }

    /**
     * Запись данных.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param valueType тип записываемого значения
     * @param sectorNumber номер сектора для записи
     * @param blockNumber номер сектора для записи
     * @param blocksCount количество блоков данных, которое нужно записать (1..3)
     * @return успех записи
     */
    public boolean writeData(Mode encryptionMode, ValueTypeParameter valueType, int sectorNumber, int blockNumber, int blocksCount) {
        return this.applied(
                MifarePlusWriteData,
                encryptionMode.getValue(),
                valueType.getParameterValue(),
                (byte) sectorNumber, (byte) blockNumber,
                (byte) Math.clamp(blocksCount, 1, 3)
        );
    }

    /**
     * Чтение нескольких блоков SL2.
     * @author Namespace Stedd
     * @param absBlockNo абсолютный номер блока
     * @param blocksCount количество читаемых блоков (1..3)
     * @return прочитанный массив данных (1,2 или 3 блока)
     */
    public byte[] multiBlockRead(byte absBlockNo, int blocksCount) {
        return this.getDynamicDataOnly(MifarePlusMultiBlockRead, absBlockNo, (byte) Math.clamp(blocksCount, 1, 3));
    }

    /**
     * Запись нескольких блоков SL2.
     * @author Namespace Stedd
     * @param absBlockNo абсолютный номер блока
     * @param data массив данных для записи
     * @return успех записи
     */
    public boolean multiBlockWrite(byte absBlockNo, byte[] data) {
        data = data.length <= 16 ? ExoCollection.leadToLength(16, data) :
                data.length <= 32 ? ExoCollection.leadToLength(32, data) :
                        ExoCollection.leadToLength(48, data);
        return this.applied(MifarePlusMultiBlockWrite, ExoCollection.mergeArrays(
                new byte[] { absBlockNo, (byte) (data.length / 16) },
                data
        ));
    }

    /**
     * Запись данных персонализации в карту.
     * @author Namespace Stedd
     * @param valueType тип записываемого значения
     * @param sectorNumber номер сектора (используется при записи блока данных или ключа, относящегося к определенному сектору)
     * @param blockNumber номер блока (используется при записи блока данных или ключа, относящегося к определенному блоку в секторе)
     * @param data данные для записи
     * @return успех записи
     */
    public boolean writePersoExplicit(ValueTypeParameter valueType, int sectorNumber, int blockNumber, byte[] data) {
        // Зарезервировано для будущих использований
        byte[] rfu = new byte[] { (byte) 0xff, (byte) 0xff };
        // Запись данных
        return this.applied(MifarePlusWritePersoExplicit, ExoCollection.mergeArrays(
                new byte[] { valueType.getParameterValue(), (byte) sectorNumber, (byte) blockNumber },
                rfu,
                ExoCollection.leadToLength(16, data)
        ));
    }

    /**
     * Поиск релейной атаки.
     * @author Namespace Stedd
     * @param kproxFlashAddress адрес ключа Proximity Check Key во flash-памяти считывателя
     * @return показатель отсутствия релейной атаки
     */
    public boolean proximityCheck(byte[] kproxFlashAddress) {
        return this.applied(MifarePlusProximityCheck, kproxFlashAddress);
    }

    /**
     * Персонализация карты.
     * @author Namespace Stedd
     * @return успех персонализации
     */
    public boolean commitPerso() {
        // Зарезервированная команда подтверждения
        byte[] commit = new byte[] { 0x21, 0x43, 0x65, (byte) 0x87 };
        return this.applied(MifarePlusCommitPerso, commit);
    }

    /**
     * Управление аутентификацией с ключом в команде.
     * @author Namespace Stedd
     * @param authType тип операции аутентификации:
     *                 <ul>
     *                     <li>0x01 – первичная</li>
     *                     <li>0x0F – последующая</li>
     *                     <li>0x00 – сброс аутентификации</li>
     *                 </ul>
     * @param keyType тип ключа для аутентификации
     * @param sectorNumber номер сектора для аутентификации
     * @param key ключ AES-128 для аутентификации
     * @param pcdCap2 блок характеристик считывателя
     * @return успех управления
     */
    public boolean authenticateDirect(AuthenticationType.MifarePlus authType, ValueTypeParameter keyType, int sectorNumber, byte[] key, byte... pcdCap2) {
        // Обращение в pcdCap2[0] в связи с временным неподдерживанием
        pcdCap2 = new byte[0];
        // Сама аутентификация
        return this.applied(MifarePlusAuthenticateDirect, ExoCollection.mergeArrays(
                new byte[] { authType.getCode(), keyType.getParameterValue(), (byte) sectorNumber },
                ExoCollection.leadToLength(16, key),
                ExoCollection.mergeArrays((byte) pcdCap2.length, pcdCap2)
        ));
    }

}
